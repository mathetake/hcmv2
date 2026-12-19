//! `envoy.formatter.dynamic_modules`: format commands that a module parses and gives values of,
//! through the formatter hooks of the v2 ABI and the `envoy_dynamic_module_v2_callback_formatter_*`
//! callbacks, as Envoy's `DynamicModuleCommandParser` does.

use super::attributes;
use super::callbacks::{bytes, envoy_buffer, header_kind, EnvoyBuffer, ModuleBuffer, NULL_BUFFER};
use super::loader::LoadedModule;
use crate::filter::HeaderKind;
use crate::format::Context;
use crate::headers::HeaderMap;
use envoy_proxy_dynamic_modules_rust_sdk::abi;
use envoy_types::pb::envoy::extensions::formatter::dynamic_modules::v3::DynamicModuleFormatter;
use std::cell::RefCell;
use std::ffi::c_void;
use std::os::raw::c_char;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::Arc;

type ConfigNewFn = unsafe extern "C" fn(*mut c_void, EnvoyBuffer, EnvoyBuffer) -> *const c_void;
type ConfigDestroyFn = unsafe extern "C" fn(*const c_void);
type ParseFn =
  unsafe extern "C" fn(*const c_void, EnvoyBuffer, EnvoyBuffer, bool, usize) -> *const c_void;
type ProviderDestroyFn = unsafe extern "C" fn(*const c_void);
type FormatFn = unsafe extern "C" fn(*const c_void, *mut c_void, *mut ModuleBuffer) -> bool;

/// `DynamicModuleFormatterConfig`: the module and its configuration of the command parser.
pub struct FormatterConfig {
  module_config: AtomicPtr<c_void>,
  config_destroy: ConfigDestroyFn,
  parse: ParseFn,
  provider_destroy: ProviderDestroyFn,
  format: FormatFn,
  name: Vec<u8>,
  config: Vec<u8>,
  /// Dropped last, so that the hooks above stay loaded while they are called.
  _module: LoadedModule,
}

// SAFETY: a module's formatter hooks may be called from any thread, as Envoy calls them.
unsafe impl Send for FormatterConfig {}
unsafe impl Sync for FormatterConfig {}

impl Drop for FormatterConfig {
  fn drop(&mut self) {
    let config = *self.module_config.get_mut();
    if !config.is_null() {
      // SAFETY: the module made the configuration, and its providers, which hold this, are gone.
      unsafe { (self.config_destroy)(config) }
    }
  }
}

impl std::fmt::Debug for FormatterConfig {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(
      f,
      "FormatterConfig({})",
      String::from_utf8_lossy(&self.name)
    )
  }
}

/// `DynamicModuleFormatterFactory::createCommandParserFromProto`. Must be called on the main
/// thread.
pub fn new(value: &[u8]) -> Result<Arc<FormatterConfig>, String> {
  use prost::Message;
  let proto =
    DynamicModuleFormatter::decode(value).map_err(|e| format!("DynamicModuleFormatter: {e}"))?;
  let module = proto.dynamic_module_config.as_ref().ok_or(
    "Proto constraint validation failed \
     (DynamicModuleFormatterValidationError.DynamicModuleConfig: value is required)",
  )?;
  if module.module.is_some() {
    return Err("dynamic_module_config.module is not supported yet: use name".to_string());
  }
  super::callbacks::check_callbacks_visible()?;
  let loaded = LoadedModule::load(&module.name, module.do_not_close, module.load_globally)
    .map_err(|e| format!("Failed to load dynamic module: {e}"))?;
  let config = proto
    .formatter_config
    .as_ref()
    .map(crate::any::known_any_to_bytes)
    .transpose()
    .map_err(|e| format!("Failed to parse formatter config: {e}"))?
    .unwrap_or_default();
  let hook = |name: &str| {
    let symbol = format!("envoy_dynamic_module_v2_on_formatter_{name}");
    loaded.symbol(&symbol).ok_or_else(|| {
      format!("Failed to create formatter config: Failed to resolve symbol {symbol}")
    })
  };
  // SAFETY: each hook has its signature by the ABI.
  let (config_new, config_destroy, parse, provider_destroy, format) = unsafe {
    (
      std::mem::transmute::<*mut c_void, ConfigNewFn>(hook("config_new")?),
      std::mem::transmute::<*mut c_void, ConfigDestroyFn>(hook("config_destroy")?),
      std::mem::transmute::<*mut c_void, ParseFn>(hook("parse")?),
      std::mem::transmute::<*mut c_void, ProviderDestroyFn>(hook("provider_destroy")?),
      std::mem::transmute::<*mut c_void, FormatFn>(hook("format")?),
    )
  };
  let formatter = Arc::new(FormatterConfig {
    module_config: AtomicPtr::new(std::ptr::null_mut()),
    config_destroy,
    parse,
    provider_destroy,
    format,
    name: proto.formatter_name.into_bytes(),
    config,
    _module: loaded,
  });
  // SAFETY: the buffers outlive the call, and the pointer the module may keep is the
  // configuration's, which outlives the module's.
  let made = unsafe {
    config_new(
      Arc::as_ptr(&formatter) as *mut c_void,
      envoy_buffer(&formatter.name),
      envoy_buffer(&formatter.config),
    )
  };
  if made.is_null() {
    return Err(
      "Failed to create formatter config: Failed to initialize dynamic module formatter config"
        .to_string(),
    );
  }
  formatter
    .module_config
    .store(made as *mut c_void, Ordering::Release);
  Ok(formatter)
}

impl FormatterConfig {
  /// `DynamicModuleCommandParser::parse`: the module's provider of `command`, if it has one.
  pub fn parse(
    self: &Arc<Self>,
    command: &str,
    arg: &str,
    max_length: Option<usize>,
  ) -> Option<Provider> {
    // SAFETY: the configuration is the module's, and the buffers outlive the call.
    let provider = unsafe {
      (self.parse)(
        self.module_config.load(Ordering::Acquire),
        envoy_buffer(command.as_bytes()),
        envoy_buffer(arg.as_bytes()),
        max_length.is_some(),
        max_length.unwrap_or(0),
      )
    };
    (!provider.is_null()).then(|| Provider {
      config: self.clone(),
      provider,
    })
  }
}

/// `DynamicModuleFormatterProvider`: a command the module parsed.
pub struct Provider {
  config: Arc<FormatterConfig>,
  provider: *const c_void,
}

// SAFETY: as for `FormatterConfig`.
unsafe impl Send for Provider {}
unsafe impl Sync for Provider {}

impl Drop for Provider {
  fn drop(&mut self) {
    // SAFETY: the module made the provider, which nothing uses any more.
    unsafe { (self.config.provider_destroy)(self.provider) }
  }
}

impl std::fmt::Debug for Provider {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "Provider({:?})", self.config)
  }
}

/// What the formatter callbacks read: the format's context, and the values they gave, which
/// must outlive the callback that gave them.
struct FormatterContext<'a> {
  ctx: &'a Context<'a>,
  given: RefCell<Vec<Vec<u8>>>,
}

impl Provider {
  /// `DynamicModuleFormatterProvider::format`: no value if the module gives none, and an empty
  /// one if it gives an empty buffer.
  pub fn format(&self, ctx: &Context) -> Option<Vec<u8>> {
    let mut context = FormatterContext {
      ctx,
      given: RefCell::default(),
    };
    let mut result = ModuleBuffer {
      ptr: std::ptr::null(),
      length: 0,
    };
    // SAFETY: the provider is the module's, and the context outlives the call.
    let formatted = unsafe {
      (self.config.format)(
        self.provider,
        &mut context as *mut FormatterContext as *mut c_void,
        &mut result,
      )
    };
    if !formatted {
      return None;
    }
    // SAFETY: the module gives a buffer that lives until its next call on the provider.
    Some(unsafe { bytes(result) }.to_vec())
  }
}

impl attributes::Source for Context<'_> {
  fn headers(&self, kind: HeaderKind) -> Option<&HeaderMap> {
    match kind {
      HeaderKind::RequestHeaders => self.request_headers,
      HeaderKind::RequestTrailers => self.request_trailers,
      HeaderKind::ResponseHeaders => self.response_headers,
      HeaderKind::ResponseTrailers => self.response_trailers,
    }
  }

  fn stream_info(&self) -> Option<crate::format::StreamInfo<'_>> {
    Some(*self.info)
  }
}

/// # Safety
/// `ptr` is the context Envoy gave the running `on_formatter_format`.
unsafe fn context<'a>(ptr: *mut c_void) -> &'a FormatterContext<'a> {
  &*(ptr as *const FormatterContext)
}

fn headers<'a>(c: &'a FormatterContext, header_type: u32) -> Option<&'a HeaderMap> {
  attributes::Source::headers(c.ctx, header_kind(header_type)?)
}

/// Puts `value`, which the context keeps, in `result`.
///
/// # Safety
/// `result` is null or writable.
unsafe fn give(c: &FormatterContext, value: Option<Vec<u8>>, result: *mut EnvoyBuffer) -> bool {
  let Some(value) = value else {
    return false;
  };
  let buffer = envoy_buffer(&value);
  c.given.borrow_mut().push(value);
  if !result.is_null() {
    *result = buffer;
  }
  true
}

/// # Safety
/// Called by a module in `on_formatter_format`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_formatter_get_headers_size(
  ctx: *mut c_void,
  header_type: u32,
) -> usize {
  headers(context(ctx), header_type).map_or(0, |m| m.len())
}

/// # Safety
/// Called by a module in `on_formatter_format`; `result_headers` has room for every header.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_formatter_get_headers(
  ctx: *mut c_void,
  header_type: u32,
  result_headers: *mut abi::envoy_dynamic_module_type_envoy_http_header,
) -> bool {
  let Some(map) = headers(context(ctx), header_type) else {
    return false;
  };
  if !result_headers.is_null() {
    for (i, (k, v)) in map.iter().enumerate() {
      *result_headers.add(i) = abi::envoy_dynamic_module_type_envoy_http_header {
        key_ptr: k.as_ptr() as *const c_char,
        key_length: k.len(),
        value_ptr: v.as_ptr() as *const c_char,
        value_length: v.len(),
      };
    }
  }
  true
}

/// `ContextAccessor::getHeaderValue`: the `index`th value of `key`, in any case, and how many
/// there are.
///
/// # Safety
/// Called by a module in `on_formatter_format` with a valid buffer and output pointers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_formatter_get_header_value(
  ctx: *mut c_void,
  header_type: u32,
  key: ModuleBuffer,
  result: *mut EnvoyBuffer,
  index: usize,
  total_count_out: *mut usize,
) -> bool {
  let key = bytes(key).to_ascii_lowercase();
  let (value, count) = match headers(context(ctx), header_type) {
    Some(map) => map.nth_and_count(&key, index),
    None => (None, 0),
  };
  if !total_count_out.is_null() {
    *total_count_out = count;
  }
  if !result.is_null() {
    *result = value.map_or(NULL_BUFFER, envoy_buffer);
  }
  value.is_some()
}

/// # Safety
/// Called by a module in `on_formatter_format` with a valid output pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_formatter_get_attribute_string(
  ctx: *mut c_void,
  attribute_id: u32,
  result: *mut EnvoyBuffer,
) -> bool {
  use abi::envoy_dynamic_module_type_attribute_id as Id;
  let c = context(ctx);
  // `ContextAccessor` has none of the request's headers, which the HTTP filter reads itself.
  let value = attributes::id(attribute_id)
    .filter(|id| {
      !matches!(
        id,
        Id::RequestPath
          | Id::RequestUrlPath
          | Id::RequestHost
          | Id::RequestScheme
          | Id::RequestMethod
          | Id::RequestReferer
          | Id::RequestUserAgent
          | Id::RequestQuery
      )
    })
    .and_then(|id| attributes::string(c.ctx, id));
  give(c, value, result)
}

/// # Safety
/// Called by a module in `on_formatter_format` with a valid output pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_formatter_get_attribute_int(
  ctx: *mut c_void,
  attribute_id: u32,
  result: *mut u64,
) -> bool {
  let c = context(ctx);
  match attributes::id(attribute_id).and_then(|id| attributes::int(c.ctx, id)) {
    Some(v) => {
      if !result.is_null() {
        *result = v;
      }
      true
    },
    None => false,
  }
}

/// # Safety
/// Called by a module in `on_formatter_format` with a valid output pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_formatter_get_attribute_bool(
  ctx: *mut c_void,
  attribute_id: u32,
  result: *mut bool,
) -> bool {
  let c = context(ctx);
  match attributes::id(attribute_id).and_then(|id| attributes::boolean(c.ctx, id)) {
    Some(v) => {
      if !result.is_null() {
        *result = v;
      }
      true
    },
    None => false,
  }
}

/// `ContextAccessor::getDynamicMetadata`: the string at the dotted `path` in the filter's
/// metadata.
///
/// # Safety
/// Called by a module in `on_formatter_format` with valid buffers and output pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_formatter_get_dynamic_metadata(
  ctx: *mut c_void,
  filter_name: ModuleBuffer,
  path: ModuleBuffer,
  result: *mut EnvoyBuffer,
) -> bool {
  use crate::metadata::Step;
  use envoy_types::pb::google::protobuf::value::Kind;
  let c = context(ctx);
  let (filter, path) = (
    String::from_utf8_lossy(bytes(filter_name)),
    String::from_utf8_lossy(bytes(path)),
  );
  let steps: Vec<Step> = path
    .split('.')
    .map(|key| Step::Key(std::borrow::Cow::Borrowed(key)))
    .collect();
  let found = c
    .ctx
    .info
    .dynamic_metadata
    .and_then(|m| crate::metadata::lookup(m, &filter, &steps));
  match found.and_then(|v| v.kind.as_ref()) {
    Some(Kind::StringValue(s)) => {
      if !result.is_null() {
        *result = envoy_buffer(s.as_bytes());
      }
      true
    },
    _ => false,
  }
}

/// # Safety
/// Called by a module in `on_formatter_format` with a valid output pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_formatter_get_local_reply_body(
  ctx: *mut c_void,
  result: *mut EnvoyBuffer,
) -> bool {
  let body = context(ctx).ctx.local_reply_body;
  if body.is_empty() {
    return false;
  }
  if !result.is_null() {
    *result = envoy_buffer(body);
  }
  true
}

/// # Safety
/// Called by a module in `on_formatter_format`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_formatter_get_access_log_type(
  ctx: *mut c_void,
) -> u32 {
  // The ABI's values are those of `envoy.data.accesslog.v3.AccessLogType`.
  context(ctx).ctx.info.log_type as u32
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::with;
  use envoy_types::pb::envoy::extensions::dynamic_modules::v3::DynamicModuleConfig;
  use prost::Message;

  fn proto(f: impl FnOnce(&mut DynamicModuleFormatter)) -> Vec<u8> {
    with(f).encode_to_vec()
  }

  #[test]
  fn configurations_without_a_module_by_name_are_rejected() {
    let err = new(&proto(|_| {})).unwrap_err();
    assert_eq!(
      err,
      "Proto constraint validation failed \
       (DynamicModuleFormatterValidationError.DynamicModuleConfig: value is required)"
    );
    let err = new(&proto(|f| {
      f.dynamic_module_config = Some(with(|m: &mut DynamicModuleConfig| {
        m.name = "m".to_string();
        m.module = Some(Default::default());
      }));
    }))
    .unwrap_err();
    assert_eq!(
      err,
      "dynamic_module_config.module is not supported yet: use name"
    );
  }

  #[test]
  fn modules_must_see_the_callbacks_before_one_is_loaded() {
    // The test binary does not export the callbacks, as the HCM v2 module loaded without
    // `load_globally` does not.
    let err = new(&proto(|f| {
      f.dynamic_module_config = Some(with(|m: &mut DynamicModuleConfig| {
        m.name = "hcm_v2_no_such_formatter_module".to_string();
      }));
    }))
    .unwrap_err();
    assert!(err.contains("load_globally: true"), "{err}");
  }
}
