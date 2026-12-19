//! What a script sees of the stream: the handle its hooks are given and the objects the handle
//! gives, as Envoy's Lua wrappers are.
//!
//! The objects reach the stream through the callbacks of the hook that runs the script, which
//! [`Stream::enter`] lends them while it does: outside of that, as when a script keeps one in a
//! global for another stream, they are dead. A handle is only alive while its own coroutine runs,
//! and the chunk `bodyChunks` gives only until the next one comes.
//!
//! A handle's methods that wait for the stream return [`WAIT`] to a function of Lua's own, which
//! yields the coroutine; the value it is resumed with is what the method returns.

use super::{Config, Lua};
use crate::filter::{
  BodyKind,
  CalloutSpan,
  Direction,
  FilterCallbacks,
  HeaderKind,
  HttpCallout,
  HttpCalloutError,
  HttpCalloutResult,
  LocalReply,
};
use base64::Engine;
use envoy_proxy_dynamic_modules_rust_sdk::{
  envoy_log_critical,
  envoy_log_debug,
  envoy_log_error,
  envoy_log_info,
  envoy_log_trace,
  envoy_log_warn,
};
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{ListValue, Struct, Value as ProtoValue};
use mlua::{LightUserData, MultiValue, Table, UserData, UserDataFields, UserDataMethods, Value};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::Arc;

/// What a coroutine waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Wait {
  Running,
  /// The whole body, which the hook buffers.
  Body,
  BodyChunk,
  Trailers,
  HttpCall,
  /// Nothing: the script responded, which ends it.
  Responded,
}

/// What a method returns to have its coroutine yield.
const WAIT: LightUserData = LightUserData(std::ptr::null_mut::<std::ffi::c_void>().wrapping_add(1));

/// Where the handle's methods are, in the registry of each state.
const HANDLE: &str = "hcm_v2.lua.handle";

/// The methods that wait, in Lua: each returns what its coroutine is resumed with when the method
/// gives [`WAIT`].
const SHIMS: &str = r#"
local raw, WAIT = ...
local yield, select = coroutine.yield, select
local function pass(...)
  if select('#', ...) > 0 and (...) == WAIT then
    return yield()
  end
  return ...
end
local methods = {}
for name, f in pairs(raw) do
  methods[name] = f
end
for _, name in ipairs({ "body", "trailers", "httpCall", "respond" }) do
  local f = raw[name]
  methods[name] = function(...)
    return pass(f(...))
  end
end
local chunks = raw.bodyChunks
methods.bodyChunks = function(...)
  local next_chunk = chunks(...)
  return function(...)
    return pass(next_chunk(...))
  end
end
return methods
"#;

/// An HTTP call of a script.
pub(super) struct Call {
  /// The direction whose coroutine waits for the response; none for an asynchronous call.
  pub direction: Option<Direction>,
  /// `return_duplicate_headers`.
  duplicates: bool,
}

/// What the objects of one stream share: the callbacks of the hook that runs, if one does.
pub(super) struct Stream {
  config: Arc<Config>,
  cb: Cell<Option<NonNull<dyn FilterCallbacks + 'static>>>,
  /// The `filter_context` of the route's configuration, if it has one.
  pub filter_context: RefCell<Option<Arc<Struct>>>,
  calls: RefCell<HashMap<u64, Call>>,
}

/// Lends a stream's objects the callbacks of a hook while it lives.
pub(super) struct Entered<'a> {
  stream: &'a Stream,
  previous: Option<NonNull<dyn FilterCallbacks + 'static>>,
}

impl Drop for Entered<'_> {
  fn drop(&mut self) {
    self.stream.cb.set(self.previous);
  }
}

fn dead() -> mlua::Error {
  mlua::Error::RuntimeError("object used outside of proper scope".to_string())
}

fn error(message: impl Into<String>) -> mlua::Error {
  mlua::Error::RuntimeError(message.into())
}

impl Stream {
  pub fn new(config: Arc<Config>) -> Self {
    Stream {
      config,
      cb: Cell::new(None),
      filter_context: RefCell::new(None),
      calls: RefCell::new(HashMap::new()),
    }
  }

  pub fn enter<'a>(&'a self, cb: &mut dyn FilterCallbacks) -> Entered<'a> {
    let cb = NonNull::from(cb);
    // SAFETY: the pointer is only used while the guard lives, which the borrow outlives.
    let cb: NonNull<dyn FilterCallbacks + 'static> = unsafe { std::mem::transmute(cb) };
    Entered {
      stream: self,
      previous: self.cb.replace(Some(cb)),
    }
  }

  /// Runs `f` with the callbacks of the running hook; an error if none runs.
  fn with<R>(&self, f: impl FnOnce(&mut dyn FilterCallbacks) -> R) -> mlua::Result<R> {
    let Some(mut cb) = self.cb.get() else {
      return Err(dead());
    };
    // SAFETY: set by `enter` for as long as the hook's borrow lasts; `f` does not run Lua, so the
    // callbacks are not borrowed twice.
    Ok(f(unsafe { cb.as_mut() }))
  }

  pub fn take_call(&self, id: u64) -> Option<Call> {
    self.calls.borrow_mut().remove(&id)
  }
}

/// The state of one direction's coroutine, which its handle and the objects it gives share.
pub(super) struct Side {
  stream: Rc<Stream>,
  dir: Direction,
  wait: Cell<Wait>,
  end_stream: Cell<bool>,
  saw_body: Cell<bool>,
  buffered_body: Cell<bool>,
  headers_continued: Cell<bool>,
  trailers: Cell<bool>,
  /// Whether the coroutine runs.
  alive: Cell<bool>,
  /// Whether the filter dropped the coroutine, which kills what it gave.
  destroyed: Cell<bool>,
  /// How many times the coroutine stopped running, which kills what it gave before.
  epoch: Cell<u64>,
  /// `body(true)`, while the coroutine waits for the body.
  wrap_body: Cell<bool>,
  /// The header maps and the dynamic metadata that are iterated, by their bits.
  iterating: Cell<u8>,
  /// `public_key_wrapper_`: the key `importPublicKey` gave since the coroutine last stopped, and
  /// the count of its stops then.
  public_key: RefCell<Option<(u64, Vec<u8>)>>,
  /// `public_key_storage_`: the keys `importPublicKey` read, by their bytes.
  public_keys: RefCell<HashMap<Vec<u8>, super::crypto::PublicKey>>,
}

const ITER_HEADERS: u8 = 1;
const ITER_REQUEST_HEADERS: u8 = 2;
const ITER_TRAILERS: u8 = 4;
const ITER_DYNAMIC_METADATA: u8 = 8;

impl Side {
  pub fn new(stream: Rc<Stream>, dir: Direction, end_stream: bool) -> Self {
    Side {
      stream,
      dir,
      wait: Cell::new(Wait::Running),
      end_stream: Cell::new(end_stream),
      saw_body: Cell::new(false),
      buffered_body: Cell::new(false),
      headers_continued: Cell::new(false),
      trailers: Cell::new(false),
      alive: Cell::new(false),
      destroyed: Cell::new(false),
      epoch: Cell::new(0),
      wrap_body: Cell::new(false),
      iterating: Cell::new(0),
      public_key: RefCell::new(None),
      public_keys: RefCell::new(HashMap::new()),
    }
  }

  pub fn wait(&self) -> Wait {
    self.wait.get()
  }

  pub fn set_wait(&self, wait: Wait) {
    self.wait.set(wait);
  }

  pub fn set_alive(&self, alive: bool) {
    self.alive.set(alive);
  }

  pub fn set_end_stream(&self, end_stream: bool) {
    self.end_stream.set(end_stream);
  }

  pub fn set_saw_body(&self) {
    self.saw_body.set(true);
  }

  pub fn set_headers_continued(&self) {
    self.headers_continued.set(true);
  }

  pub fn set_trailers(&self) {
    self.trailers.set(true);
  }

  /// `markDead`: the coroutine stopped running, and what it was given dies with it, as do its
  /// iterations.
  pub fn mark_dead(&self) {
    self.alive.set(false);
    self.epoch.set(self.epoch.get() + 1);
    self.iterating.set(0);
  }

  pub fn destroy(&self) {
    self.destroyed.set(true);
  }

  /// The callbacks, for an object the coroutine gave.
  fn with<R>(&self, f: impl FnOnce(&mut dyn FilterCallbacks) -> R) -> mlua::Result<R> {
    if self.destroyed.get() {
      return Err(dead());
    }
    self.stream.with(f)
  }

  fn kinds(&self) -> (HeaderKind, HeaderKind, BodyKind, BodyKind) {
    match self.dir {
      Direction::Decode => (
        HeaderKind::RequestHeaders,
        HeaderKind::RequestTrailers,
        BodyKind::ReceivedRequest,
        BodyKind::BufferedRequest,
      ),
      Direction::Encode => (
        HeaderKind::ResponseHeaders,
        HeaderKind::ResponseTrailers,
        BodyKind::ReceivedResponse,
        BodyKind::BufferedResponse,
      ),
    }
  }
}

/// What gave an object: the side whose coroutine ran, until it stops.
#[derive(Clone)]
pub(super) struct Owner {
  side: Rc<Side>,
  epoch: u64,
}

impl Owner {
  pub fn of(side: &Rc<Side>) -> Owner {
    Owner {
      side: side.clone(),
      epoch: side.epoch.get(),
    }
  }

  /// Whether the side runs, as it did when the object was given.
  pub fn alive(&self) -> bool {
    self.side.alive.get() && self.side.epoch.get() == self.epoch && !self.side.destroyed.get()
  }

  fn check(&self) -> mlua::Result<()> {
    if !self.alive() {
      return Err(dead());
    }
    Ok(())
  }

  fn with<R>(&self, f: impl FnOnce(&mut dyn FilterCallbacks) -> R) -> mlua::Result<R> {
    self.check()?;
    self.side.with(f)
  }
}

impl std::ops::Deref for Owner {
  type Target = Side;

  fn deref(&self) -> &Side {
    &self.side
  }
}

/// `addData` of the chunk the body hook has, which the buffered body then ends with.
pub(super) fn buffer_received(cb: &mut dyn FilterCallbacks, dir: Direction) {
  let (received, buffered) = match dir {
    Direction::Decode => (BodyKind::ReceivedRequest, BodyKind::BufferedRequest),
    Direction::Encode => (BodyKind::ReceivedResponse, BodyKind::BufferedResponse),
  };
  if cb.received_buffered_body(dir) {
    return;
  }
  let chunk = cb
    .body_mut(received)
    .map(std::mem::take)
    .unwrap_or_default();
  cb.append_body(buffered, &chunk);
}

/// What `body()` gives once the stream ended: the buffered body, if there is one or the script
/// asked for one anyway.
pub(super) fn body(lua: &Lua, side: &Rc<Side>) -> mlua::Result<MultiValue> {
  let (_, _, _, buffered) = side.kinds();
  let wrap = side.wrap_body.get();
  let has =
    side.with(|cb| cb.body(buffered).is_some() || (wrap && cb.append_body(buffered, b"")))?;
  if !has {
    return Ok(MultiValue::new());
  }
  one(
    lua,
    Buffer {
      side: Owner::of(side),
      kind: buffered,
    },
  )
}

/// What `trailers()` gives once they come.
pub(super) fn trailers(lua: &Lua, side: &Rc<Side>) -> mlua::Result<MultiValue> {
  let (_, trailers, ..) = side.kinds();
  one(
    lua,
    Headers {
      side: Owner::of(side),
      kind: trailers,
      bit: ITER_TRAILERS,
      always: true,
    },
  )
}

/// The values an HTTP call's response resumes its coroutine with: its headers and its body, or
/// a 503 for a call that failed.
pub(super) fn http_response(
  lua: &Lua,
  call: &Call,
  result: HttpCalloutResult,
) -> mlua::Result<MultiValue> {
  let headers = lua.create_table()?;
  let body = match result {
    HttpCalloutResult::Success { headers: h, body } => {
      if call.duplicates {
        let mut keys: Vec<&[u8]> = Vec::new();
        for (k, _) in h.iter() {
          if !keys.contains(&k) {
            keys.push(k);
          }
        }
        for k in keys {
          let values = h.get_all(k);
          let key = lua.create_string(k)?;
          if values.len() > 1 {
            let list = lua.create_table()?;
            for (i, v) in values.iter().enumerate() {
              list.raw_set(i + 1, lua.create_string(v)?)?;
            }
            headers.set(key, list)?;
          } else {
            headers.set(key, lua.create_string(values[0])?)?;
          }
        }
      } else {
        for (k, v) in h.iter() {
          headers.set(lua.create_string(k)?, lua.create_string(v)?)?;
        }
      }
      body
    },
    HttpCalloutResult::Reset | HttpCalloutResult::ExceedResponseBufferLimit => {
      headers.set(":status", "503")?;
      b"upstream failure".to_vec()
    },
  };
  let body = if body.is_empty() {
    Value::Nil
  } else {
    Value::String(lua.create_string(&body)?)
  };
  Ok(MultiValue::from_vec(vec![Value::Table(headers), body]))
}

fn one(lua: &Lua, object: impl UserData + 'static) -> mlua::Result<MultiValue> {
  Ok(MultiValue::from_vec(vec![Value::UserData(
    lua.create_userdata(object)?,
  )]))
}

fn type_name(v: &Value) -> &'static str {
  match v {
    Value::Nil => "nil",
    Value::Boolean(_) => "boolean",
    Value::LightUserData(_) => "userdata",
    Value::Integer(_) | Value::Number(_) => "number",
    Value::String(_) => "string",
    Value::Table(_) => "table",
    Value::Function(_) => "function",
    Value::Thread(_) => "thread",
    Value::UserData(_) => "userdata",
    _ => "no value",
  }
}

fn bad_argument(n: usize, function: &str, expected: &str, got: Option<&Value>) -> mlua::Error {
  error(format!(
    "bad argument #{n} to '{function}' ({expected} expected, got {})",
    got.map_or("no value", type_name)
  ))
}

/// A number as Lua writes it, with `%.14g`.
fn number_string(n: f64) -> String {
  if n.fract() == 0.0 && n.abs() < 1e15 {
    return format!("{}", n as i64);
  }
  if n.is_nan() {
    return "nan".to_string();
  }
  if n.is_infinite() {
    return if n > 0.0 { "inf" } else { "-inf" }.to_string();
  }
  let exponent = n.abs().log10().floor() as i32;
  if (-5 .. 14).contains(&exponent) {
    let s = format!("{:.*}", (13 - exponent).max(0) as usize, n);
    let s = s.trim_end_matches('0').trim_end_matches('.');
    return s.to_string();
  }
  let s = format!("{:.13e}", n);
  let (mantissa, exp) = s.split_once('e').unwrap_or((&s, "0"));
  let mantissa = mantissa.trim_end_matches('0').trim_end_matches('.');
  let exp: i32 = exp.parse().unwrap_or(0);
  format!(
    "{mantissa}e{}{:02}",
    if exp < 0 { '-' } else { '+' },
    exp.abs()
  )
}

/// `luaL_checklstring`: a string, or a number as one.
fn string_arg(args: &MultiValue, i: usize, function: &str) -> mlua::Result<Vec<u8>> {
  match args.get(i) {
    Some(Value::String(s)) => Ok(s.as_bytes().to_vec()),
    Some(Value::Integer(n)) => Ok(n.to_string().into_bytes()),
    Some(Value::Number(n)) => Ok(number_string(*n).into_bytes()),
    v => Err(bad_argument(i + 2, function, "string", v)),
  }
}

/// `luaL_optlstring`: none for nil or no value.
fn opt_string_arg(args: &MultiValue, i: usize, function: &str) -> mlua::Result<Option<Vec<u8>>> {
  match args.get(i) {
    None | Some(Value::Nil) => Ok(None),
    _ => string_arg(args, i, function).map(Some),
  }
}

/// `luaL_checkinteger`.
fn integer_arg(args: &MultiValue, i: usize, function: &str) -> mlua::Result<i64> {
  match args.get(i) {
    Some(Value::Integer(n)) => Ok(*n),
    Some(Value::Number(n)) => Ok(*n as i64),
    Some(Value::String(s)) => s
      .to_str()
      .ok()
      .and_then(|s| s.trim().parse::<f64>().ok())
      .map(|n| n as i64)
      .ok_or_else(|| bad_argument(i + 2, function, "number", args.get(i))),
    v => Err(bad_argument(i + 2, function, "number", v)),
  }
}

fn lowercase(key: &[u8]) -> Vec<u8> {
  key.to_ascii_lowercase()
}

/// `buildHeadersFromTable`: the headers of a table, whose values are strings, numbers, or tables
/// of them for a header with more than one value.
fn table_headers(table: &Table) -> mlua::Result<Vec<(Vec<u8>, Vec<u8>)>> {
  let value_string = |v: &Value| -> mlua::Result<Vec<u8>> {
    match v {
      Value::String(s) => Ok(s.as_bytes().to_vec()),
      Value::Integer(n) => Ok(n.to_string().into_bytes()),
      Value::Number(n) => Ok(number_string(*n).into_bytes()),
      v => Err(error(format!(
        "header value must be a string or number, got {}",
        type_name(v)
      ))),
    }
  };
  let mut headers = Vec::new();
  for pair in table.pairs::<Value, Value>() {
    let (k, v) = pair?;
    let Value::String(k) = &k else {
      return Err(error(format!(
        "header key must be a string, got {}",
        type_name(&k)
      )));
    };
    let key = lowercase(&k.as_bytes());
    if let Value::Table(values) = &v {
      for value in values.pairs::<Value, Value>() {
        headers.push((key.clone(), value_string(&value?.1)?));
      }
    } else {
      headers.push((key, value_string(&v)?));
    }
  }
  Ok(headers)
}

/// A protobuf value in Lua, as `MetadataMapHelper::setValue` gives it.
fn to_lua(lua: &Lua, v: &ProtoValue) -> mlua::Result<Value> {
  Ok(match &v.kind {
    None | Some(Kind::NullValue(_)) => Value::Nil,
    Some(Kind::NumberValue(n)) => Value::Number(*n),
    Some(Kind::BoolValue(b)) => Value::Boolean(*b),
    Some(Kind::StringValue(s)) => Value::String(lua.create_string(s)?),
    Some(Kind::StructValue(s)) => Value::Table(struct_table(lua, s)?),
    Some(Kind::ListValue(l)) => {
      let t = lua.create_table_with_capacity(l.values.len(), 0)?;
      for (i, v) in l.values.iter().enumerate() {
        t.raw_set(i + 1, to_lua(lua, v)?)?;
      }
      Value::Table(t)
    },
    Some(_) => Value::Nil,
  })
}

fn struct_table(lua: &Lua, s: &Struct) -> mlua::Result<Table> {
  let t = lua.create_table_with_capacity(0, s.fields.len())?;
  for (k, v) in &s.fields {
    t.set(k.as_str(), to_lua(lua, v)?)?;
  }
  Ok(t)
}

/// A Lua value as a protobuf value, as `MetadataMapHelper::loadValue` takes it.
fn from_lua(v: &Value) -> mlua::Result<Kind> {
  Ok(match v {
    Value::Nil => Kind::NullValue(0),
    Value::Integer(n) => Kind::NumberValue(*n as f64),
    Value::Number(n) => Kind::NumberValue(*n),
    Value::Boolean(b) => Kind::BoolValue(*b),
    Value::String(s) => {
      let bytes = s.as_bytes();
      let bytes = bytes.split(|b| *b == 0).next().unwrap_or_default();
      Kind::StringValue(String::from_utf8_lossy(bytes).into_owned())
    },
    Value::Table(t) => {
      // `tableLength`: a list if every key is a whole number from 1.
      let mut length = 0.0f64;
      let mut list = true;
      for pair in t.clone().pairs::<Value, Value>() {
        let (k, _) = pair?;
        let n = match k {
          Value::Integer(n) => n as f64,
          Value::Number(n) => n,
          _ => {
            list = false;
            break;
          },
        };
        if n.floor() != n || n < 1.0 {
          list = false;
          break;
        }
        length = length.max(n);
      }
      if list && length > 0.0 {
        let mut values = Vec::new();
        for i in 1 ..= length as i64 {
          values.push(crate::metadata::value(from_lua(&t.raw_get::<Value>(i)?)?));
        }
        let mut list = ListValue::default();
        list.values = values;
        Kind::ListValue(list)
      } else {
        let mut fields = HashMap::new();
        for pair in t.clone().pairs::<Value, Value>() {
          let (k, v) = pair?;
          let Value::String(k) = &k else {
            return Err(error(format!(
              "unexpected type {} in table key (only string keys are supported)",
              type_name(&k)
            )));
          };
          let key = k.as_bytes();
          let key = key.split(|b| *b == 0).next().unwrap_or_default();
          fields.insert(
            String::from_utf8_lossy(key).into_owned(),
            crate::metadata::value(from_lua(&v)?),
          );
        }
        let mut s = Struct::default();
        s.fields = fields.into_iter().collect();
        Kind::StructValue(s)
      }
    },
    v => {
      return Err(error(format!(
        "unexpected type '{}' in dynamicMetadata",
        type_name(v)
      )));
    },
  })
}

/// The stream handle, which the hooks are given.
pub(super) struct Handle(pub Rc<Side>);

impl UserData for Handle {
  fn add_fields<F: UserDataFields<Self>>(fields: &mut F) {
    fields.add_meta_field_with("__index", |lua| lua.named_registry_value::<Table>(HANDLE));
  }
}

/// A method of the handle, which only runs while the handle's coroutine does.
fn method<F>(lua: &Lua, methods: &Table, name: &str, f: F) -> mlua::Result<()>
where
  F: Fn(&Lua, &Rc<Side>, MultiValue) -> mlua::Result<MultiValue> + 'static,
{
  let function = lua.create_function(move |lua, (handle, args): (Value, MultiValue)| {
    let Value::UserData(ud) = &handle else {
      return Err(error("handle expected"));
    };
    let handle = ud.borrow::<Handle>()?;
    if !handle.0.alive.get() || handle.0.destroyed.get() {
      return Err(dead());
    }
    f(lua, &handle.0, args)
  })?;
  methods.set(name, function)
}

fn wait(side: &Side, wait: Wait) -> mlua::Result<MultiValue> {
  side.wait.set(wait);
  Ok(MultiValue::from_vec(vec![Value::LightUserData(WAIT)]))
}

fn nothing() -> mlua::Result<MultiValue> {
  Ok(MultiValue::new())
}

fn value(v: impl mlua::IntoLua, lua: &Lua) -> mlua::Result<MultiValue> {
  Ok(MultiValue::from_vec(vec![v.into_lua(lua)?]))
}

/// The handle's methods, and the globals the hooks see, in a state whose script has a hook.
pub(super) fn register(lua: &Lua) -> mlua::Result<()> {
  let raw = lua.create_table()?;
  method(lua, &raw, "headers", |lua, side, _| {
    let (headers, ..) = side.kinds();
    one(
      lua,
      Headers {
        side: Owner::of(side),
        kind: headers,
        bit: ITER_HEADERS,
        always: false,
      },
    )
  })?;
  method(lua, &raw, "requestHeaders", |lua, side, _| {
    if !side.with(|cb| cb.headers(HeaderKind::RequestHeaders).is_some())? {
      return value(Value::Nil, lua);
    }
    one(
      lua,
      Headers {
        side: Owner::of(side),
        kind: HeaderKind::RequestHeaders,
        bit: ITER_REQUEST_HEADERS,
        always: true,
      },
    )
  })?;
  method(lua, &raw, "body", |lua, side, args| {
    let wrap = match args.front() {
      None => false,
      Some(Value::Boolean(b)) => *b,
      v => return Err(bad_argument(2, "body", "boolean", v)),
    };
    if side.end_stream.get() {
      if !side.buffered_body.get() && side.saw_body.get() {
        return Err(error("cannot call body() after body has been streamed"));
      }
      side.wrap_body.set(wrap);
      return body(lua, side);
    }
    if side.saw_body.get() {
      return Err(error("cannot call body() after body streaming has started"));
    }
    side.buffered_body.set(true);
    side.wrap_body.set(wrap);
    wait(side, Wait::Body)
  })?;
  method(lua, &raw, "bodyChunks", |lua, side, _| {
    if side.saw_body.get() {
      return Err(error(
        "cannot call bodyChunks after body processing has begun",
      ));
    }
    let side = side.clone();
    let next = lua.create_function(move |_, _: MultiValue| {
      if !side.alive.get() || side.destroyed.get() {
        return Err(dead());
      }
      if side.end_stream.get() {
        return nothing();
      }
      wait(&side, Wait::BodyChunk)
    })?;
    value(next, lua)
  })?;
  method(lua, &raw, "trailers", |lua, side, _| {
    if side.trailers.get() {
      return trailers(lua, side);
    }
    if side.end_stream.get() {
      return nothing();
    }
    wait(side, Wait::Trailers)
  })?;
  method(lua, &raw, "metadata", |lua, side, args| {
    let ns = opt_string_arg(&args, 0, "metadata")?.unwrap_or_default();
    let ns = String::from_utf8_lossy(&ns).into_owned();
    let config = side.stream.config.clone();
    // `callbacks->route()`, which picks the route again once its cache is cleared.
    let s = side.with(|cb| {
      if !cb.has_route() {
        return None;
      }
      let metadata = cb.route_metadata()?;
      let names: Vec<&str> = if ns.is_empty() {
        vec![&config.filter_name, "envoy.filters.http.lua"]
      } else {
        vec![&ns]
      };
      names
        .iter()
        .find_map(|n| metadata.filter_metadata.get(*n))
        .cloned()
    })?;
    one(lua, MetadataMap(Owner::of(side), s.unwrap_or_default()))
  })?;
  method(lua, &raw, "streamInfo", |lua, side, _| {
    one(lua, StreamInfoObject(Owner::of(side)))
  })?;
  method(lua, &raw, "connection", |lua, side, _| {
    one(lua, Connection(Owner::of(side)))
  })?;
  method(lua, &raw, "connectionStreamInfo", |lua, side, _| {
    one(lua, ConnectionStreamInfo(Owner::of(side)))
  })?;
  method(lua, &raw, "route", |lua, side, _| {
    one(lua, Route(Owner::of(side)))
  })?;
  method(lua, &raw, "virtualHost", |lua, side, _| {
    one(lua, VirtualHost(Owner::of(side)))
  })?;
  method(lua, &raw, "filterContext", |lua, side, _| {
    let context = side
      .stream
      .filter_context
      .borrow()
      .clone()
      .unwrap_or_else(|| side.stream.config.filter_context.clone());
    one(lua, MetadataMap(Owner::of(side), (*context).clone()))
  })?;
  method(lua, &raw, "httpCall", http_call)?;
  method(lua, &raw, "respond", respond)?;
  for (name, level) in [
    ("logTrace", 0),
    ("logDebug", 1),
    ("logInfo", 2),
    ("logWarn", 3),
    ("logErr", 4),
    ("logCritical", 5),
  ] {
    method(lua, &raw, name, move |_, _, args| {
      let message = string_arg(&args, 0, name)?;
      let message = String::from_utf8_lossy(&message);
      match level {
        0 => envoy_log_trace!("script log: {}", message),
        1 => envoy_log_debug!("script log: {}", message),
        2 => envoy_log_info!("script log: {}", message),
        3 => envoy_log_warn!("script log: {}", message),
        4 => envoy_log_error!("script log: {}", message),
        _ => envoy_log_critical!("script log: {}", message),
      }
      nothing()
    })?;
  }
  method(lua, &raw, "base64Escape", |lua, _, args| {
    let input = string_arg(&args, 0, "base64Escape")?;
    let output = base64::engine::general_purpose::STANDARD.encode(input);
    value(output, lua)
  })?;
  method(lua, &raw, "base64Decode", |lua, _, args| {
    let input = string_arg(&args, 0, "base64Decode")?;
    match base64_unescape(&input) {
      Some(output) => value(lua.create_string(output)?, lua),
      None => value(Value::Nil, lua),
    }
  })?;
  method(lua, &raw, "timestamp", |lua, _, args| {
    let unit = opt_string_arg(&args, 0, "timestamp")?.unwrap_or_default();
    if !unit.is_empty() && resolution(&unit) != Some(0) {
      return Err(error("timestamp format must be MILLISECOND."));
    }
    value(now().as_millis() as f64, lua)
  })?;
  method(lua, &raw, "timestampString", |lua, _, args| {
    let unit = opt_string_arg(&args, 0, "timestampString")?.unwrap_or_default();
    let now = now();
    let resolution = if unit.is_empty() {
      Some(0)
    } else {
      resolution(&unit)
    };
    match resolution {
      Some(0) => value(now.as_millis().to_string(), lua),
      Some(1) => value(now.as_micros().to_string(), lua),
      _ => Err(error(
        "timestamp format must be MILLISECOND or MICROSECOND.",
      )),
    }
  })?;
  method(lua, &raw, "setUpstreamOverrideHost", |_, side, args| {
    let host = string_arg(&args, 0, "setUpstreamOverrideHost")?;
    let host = String::from_utf8_lossy(&host).into_owned();
    if !is_ip_authority(&host) {
      return Err(error("host is not a valid IP address"));
    }
    let strict = match args.get(1) {
      None => false,
      Some(Value::Boolean(b)) => *b,
      v => return Err(bad_argument(3, "setUpstreamOverrideHost", "boolean", v)),
    };
    side.with(|cb| cb.set_upstream_override_host(&host, strict))?;
    nothing()
  })?;
  method(lua, &raw, "clearRouteCache", |_, side, _| {
    side.with(|cb| cb.clear_route_cache())?;
    nothing()
  })?;
  method(lua, &raw, "importPublicKey", import_public_key)?;
  method(lua, &raw, "verifySignature", verify_signature)?;
  method(lua, &raw, "stats", |_, _, _| {
    Err(error("stats() is not supported by HCM v2"))
  })?;
  let shims: mlua::Function = lua.load(SHIMS).set_name("=hcm_v2").into_function()?;
  let methods: Table = shims.call((raw, Value::LightUserData(WAIT)))?;
  lua.set_named_registry_value(HANDLE, methods)?;
  let resolution = lua.create_table()?;
  resolution.set("MILLISECOND", 0)?;
  resolution.set("MICROSECOND", 1)?;
  lua.globals().set("EnvoyTimestampResolution", resolution)
}

fn now() -> std::time::Duration {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .unwrap_or_default()
}

/// The `EnvoyTimestampResolution` a unit names: `absl::SimpleAtoi` of it.
fn resolution(unit: &[u8]) -> Option<u128> {
  let s = std::str::from_utf8(unit).ok()?.trim();
  let s = s.strip_prefix('+').unwrap_or(s);
  s.parse::<u128>().ok()
}

/// `absl::Base64Unescape`: standard base64, padded or not.
fn base64_unescape(input: &[u8]) -> Option<Vec<u8>> {
  let engine = base64::engine::GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    base64::engine::GeneralPurposeConfig::new()
      .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent)
      .with_decode_allow_trailing_bits(true),
  );
  engine.decode(input).ok()
}

/// `Http::Utility::parseAuthority(host).is_ip_address_`.
fn is_ip_authority(host: &str) -> bool {
  if host.parse::<std::net::SocketAddr>().is_ok() || host.parse::<std::net::IpAddr>().is_ok() {
    return true;
  }
  if let Some(rest) = host.strip_prefix('[') {
    if let Some((ip, _)) = rest.split_once(']') {
      return ip.parse::<std::net::Ipv6Addr>().is_ok();
    }
  }
  match host.rsplit_once(':') {
    Some((ip, port)) if port.parse::<u16>().is_ok() => ip.parse::<std::net::Ipv4Addr>().is_ok(),
    _ => false,
  }
}

/// `httpCall(cluster, headers, body, timeout_ms, asynchronous)`, or with a table of options in
/// place of the last two.
fn http_call(lua: &Lua, side: &Rc<Side>, args: MultiValue) -> mlua::Result<MultiValue> {
  let options = match args.get(3) {
    Some(Value::Table(t)) => Some(t.clone()),
    _ => None,
  };
  let mut timeout_ms = 0;
  let mut asynchronous = false;
  let mut sampled = None;
  let mut duplicates = false;
  let mut send_xff = true;
  if let Some(options) = &options {
    for pair in options.pairs::<Value, Value>() {
      let (k, v) = pair?;
      let Value::String(key) = &k else {
        return Err(error("httpCall() options key must be a string"));
      };
      let truthy = !matches!(v, Value::Nil | Value::Boolean(false));
      match &*key.to_string_lossy() {
        "asynchronous" => asynchronous = truthy,
        "timeout_ms" => {
          let n = match v {
            Value::Integer(n) => n,
            Value::Number(n) if n.fract() == 0.0 => n as i64,
            _ => return Err(error("'timeout_ms' option must be an integer")),
          };
          if n < 0 {
            return Err(error("http call timeout must be >= 0"));
          }
          timeout_ms = n as u64;
        },
        "trace_sampled" => sampled = Some(truthy),
        "return_duplicate_headers" => duplicates = truthy,
        "send_xff" => send_xff = truthy,
        other => {
          return Err(error(format!(
            "\"{other}\" is not valid key for httpCall() options"
          )));
        },
      }
    }
  } else {
    match args.get(4) {
      None | Some(Value::Boolean(_)) => {},
      _ => {
        return Err(error(
          "http call asynchronous flag must be 'true', 'false', or empty",
        ));
      },
    }
    let timeout = integer_arg(&args, 3, "httpCall")?;
    if timeout < 0 {
      return Err(error("http call timeout must be >= 0"));
    }
    timeout_ms = timeout as u64;
    asynchronous = matches!(args.get(4), Some(Value::Boolean(true)));
  }
  let cluster = string_arg(&args, 0, "httpCall")?;
  let Some(Value::Table(headers)) = args.get(1) else {
    return Err(bad_argument(3, "httpCall", "table", args.get(1)));
  };
  let body = opt_string_arg(&args, 2, "httpCall")?;
  let mut headers = table_headers(headers)?;
  if let Some(body) = &body {
    headers.retain(|(k, _)| k != b"content-length");
    headers.push((
      b"content-length".to_vec(),
      body.len().to_string().into_bytes(),
    ));
  }
  let has = |name: &[u8]| headers.iter().any(|(k, _)| k == name);
  if !has(b":path") || !has(b":method") || !(has(b":authority") || has(b"host")) {
    return Err(error(
      "http call headers must include ':path', ':method', and ':authority'",
    ));
  }
  let callout = HttpCallout {
    cluster: String::from_utf8_lossy(&cluster).into_owned(),
    headers,
    body: body.unwrap_or_default(),
    timeout_ms,
    skip_xff: !send_xff,
    span: Some(CalloutSpan {
      sampled,
      ..CalloutSpan::default()
    }),
    ..HttpCallout::default()
  };
  // An asynchronous call has no one to hear its response, and goes on when the stream is over,
  // as the requests Envoy sends with no callbacks do, until it ends or times out.
  let sent = if asynchronous {
    side.with(|cb| {
      let id = cb.start_http_stream(callout, true)?;
      let close_after_ms = if timeout_ms > 0 {
        timeout_ms
      } else {
        u64::from(u32::MAX)
      };
      cb.detach_http_stream(id, close_after_ms, None);
      Ok(id)
    })?
  } else {
    side.with(|cb| cb.http_callout(callout))?
  };
  match sent {
    Ok(_) if asynchronous => nothing(),
    Ok(id) => {
      side.stream.calls.borrow_mut().insert(
        id,
        Call {
          direction: Some(side.dir),
          duplicates,
        },
      );
      wait(side, Wait::HttpCall)
    },
    Err(HttpCalloutError::ClusterNotFound) => {
      Err(error("http call cluster invalid. Must be configured"))
    },
    Err(HttpCalloutError::MissingRequiredHeaders) => Err(error(
      "http call headers must include ':path', ':method', and ':authority'",
    )),
    Err(HttpCalloutError::CannotCreateRequest) if asynchronous => nothing(),
    Err(HttpCalloutError::CannotCreateRequest) => http_response(
      lua,
      &Call {
        direction: None,
        duplicates,
      },
      HttpCalloutResult::Reset,
    ),
  }
}

/// `respond(headers, body)`: a local reply, which ends the script.
fn respond(_: &Lua, side: &Rc<Side>, args: MultiValue) -> mlua::Result<MultiValue> {
  if side.headers_continued.get() {
    return Err(error(
      "respond() cannot be called if headers have been continued",
    ));
  }
  let Some(Value::Table(table)) = args.front() else {
    return Err(bad_argument(2, "respond", "table", args.front()));
  };
  let body = opt_string_arg(&args, 1, "respond")?;
  let mut headers = table_headers(table)?;
  let status = headers
    .iter()
    .find(|(k, _)| k == b":status")
    .and_then(|(_, v)| resolution(v))
    .filter(|s| (200 .. 600).contains(s));
  let Some(status) = status else {
    return Err(error(":status must be between 200-599"));
  };
  if let Some(body) = &body {
    headers.retain(|(k, _)| k != b"content-length");
    headers.push((
      b"content-length".to_vec(),
      body.len().to_string().into_bytes(),
    ));
  }
  // The reply has its status already.
  headers.retain(|(k, _)| k != b":status");
  if side.dir == Direction::Encode {
    return Err(error(
      "respond not currently supported in the response path",
    ));
  }
  side.with(|cb| {
    cb.send_local_reply(LocalReply {
      status: status as u32,
      headers,
      body: body.unwrap_or_default(),
      details: "lua_response".to_string(),
      ..LocalReply::default()
    })
  })?;
  wait(side, Wait::Responded)
}

/// A header map: the handle's own, which can be changed until its headers go on, or the request
/// headers or trailers, which always can.
struct Headers {
  side: Owner,
  kind: HeaderKind,
  /// The bit of the map in [`Side::iterating`].
  bit: u8,
  always: bool,
}

impl Headers {
  /// `checkModifiable`, which clears the route cache for a change of the request's headers while
  /// they are the handle's.
  fn modifiable(&self) -> mlua::Result<()> {
    if self.side.iterating.get() & self.bit != 0 {
      return Err(error("header map cannot be modified while iterating"));
    }
    if self.always {
      return Ok(());
    }
    if self.side.headers_continued.get() {
      return Err(error("header map can no longer be modified"));
    }
    if self.side.dir == Direction::Decode && self.side.stream.config.clear_route_cache {
      self.side.with(|cb| cb.clear_route_cache())?;
    }
    Ok(())
  }

  fn read<R>(&self, f: impl FnOnce(&crate::headers::HeaderMap) -> R) -> mlua::Result<R> {
    self
      .side
      .with(|cb| cb.headers(self.kind).map(f))?
      .ok_or_else(dead)
  }

  fn write(&self, f: impl FnOnce(&mut crate::headers::HeaderMap)) -> mlua::Result<()> {
    self
      .side
      .with(|cb| cb.headers_mut(self.kind).map(f))?
      .ok_or_else(dead)
  }
}

impl UserData for Headers {
  fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
    methods.add_method("add", |_, this, args: MultiValue| {
      this.modifiable()?;
      let key = lowercase(&string_arg(&args, 0, "add")?);
      let value = string_arg(&args, 1, "add")?;
      let kind = this.kind;
      this.write(|h| match kind {
        HeaderKind::RequestHeaders => h.add_request_header(&key, &value),
        HeaderKind::ResponseHeaders => h.add_response_header(&key, &value),
        HeaderKind::ResponseTrailers => h.add_response_trailer(&key, &value),
        HeaderKind::RequestTrailers => h.add(&key, &value),
      })
    });
    methods.add_method("get", |lua, this, args: MultiValue| {
      let key = lowercase(&string_arg(&args, 0, "get")?);
      let joined = this.read(|h| {
        let values = h.get_all(&key);
        (!values.is_empty()).then(|| values.join(&b","[..]))
      })?;
      match joined {
        Some(v) => value(lua.create_string(v)?, lua),
        None => nothing(),
      }
    });
    methods.add_method("getAtIndex", |lua, this, args: MultiValue| {
      let key = lowercase(&string_arg(&args, 0, "getAtIndex")?);
      let index = match args.get(1) {
        Some(Value::Integer(n)) => *n,
        Some(Value::Number(n)) => *n as i64,
        v => return Err(bad_argument(3, "getAtIndex", "number", v)),
      };
      let found = this.read(|h| {
        usize::try_from(index)
          .ok()
          .and_then(|i| h.get_nth(&key, i).map(<[u8]>::to_vec))
      })?;
      match found {
        Some(v) => value(lua.create_string(v)?, lua),
        None => nothing(),
      }
    });
    methods.add_method("getNumValues", |lua, this, args: MultiValue| {
      let key = lowercase(&string_arg(&args, 0, "getNumValues")?);
      let n = this.read(|h| h.count(&key))?;
      value(n as f64, lua)
    });
    methods.add_method("remove", |_, this, args: MultiValue| {
      this.modifiable()?;
      let key = lowercase(&string_arg(&args, 0, "remove")?);
      this.write(|h| {
        h.remove(&key);
      })
    });
    methods.add_method("replace", |_, this, args: MultiValue| {
      this.modifiable()?;
      let key = lowercase(&string_arg(&args, 0, "replace")?);
      let value = string_arg(&args, 1, "replace")?;
      this.write(|h| h.set(&key, &value))
    });
    methods.add_method("setHttp1ReasonPhrase", |_, this, args: MultiValue| {
      this.modifiable()?;
      string_arg(&args, 0, "setHttp1ReasonPhrase")?;
      Ok(())
    });
    methods.add_meta_method("__pairs", |lua, this, ()| {
      if this.side.iterating.get() & this.bit != 0 {
        return Err(error(
          "cannot create a second iterator before completing the first",
        ));
      }
      let entries = this.read(|h| h.pairs())?;
      this
        .side
        .iterating
        .set(this.side.iterating.get() | this.bit);
      let side = this.side.clone();
      let bit = this.bit;
      let next = Cell::new(0);
      lua.create_function(move |lua, _: MultiValue| {
        let i = next.get();
        let Some((k, v)) = entries.get(i) else {
          side.iterating.set(side.iterating.get() & !bit);
          return nothing();
        };
        next.set(i + 1);
        Ok(MultiValue::from_vec(vec![
          Value::String(lua.create_string(k)?),
          Value::String(lua.create_string(v)?),
        ]))
      })
    });
  }
}

/// A body: the buffered one, or a chunk `bodyChunks` gave.
pub(super) struct Buffer {
  side: Owner,
  kind: BodyKind,
}

impl Buffer {
  pub fn chunk(side: &Rc<Side>) -> Self {
    let (_, _, received, _) = side.kinds();
    Buffer {
      side: Owner::of(side),
      kind: received,
    }
  }

  fn check(&self) -> mlua::Result<()> {
    self.side.check()
  }

  fn read<R>(&self, f: impl FnOnce(&[u8]) -> R) -> mlua::Result<R> {
    self.check()?;
    self
      .side
      .with(|cb| cb.body(self.kind).map(f))?
      .ok_or_else(dead)
  }
}

impl UserData for Buffer {
  fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
    methods.add_method("length", |_, this, ()| this.read(|b| b.len() as f64));
    methods.add_method("getBytes", |lua, this, args: MultiValue| {
      let index = integer_arg(&args, 0, "getBytes")?;
      let length = integer_arg(&args, 1, "getBytes")?;
      let bytes = this.read(|b| {
        if index < 0 || length < 0 || (index as u64).saturating_add(length as u64) > b.len() as u64
        {
          return None;
        }
        Some(b[index as usize .. (index + length) as usize].to_vec())
      })?;
      match bytes {
        Some(bytes) => lua.create_string(bytes),
        None => Err(error(
          "index/length must be >= 0 and (index + length) must be <= buffer size",
        )),
      }
    });
    methods.add_method("setBytes", |_, this, args: MultiValue| {
      let bytes = string_arg(&args, 0, "setBytes")?;
      this.check()?;
      let (headers, ..) = this.side.kinds();
      let kind = this.kind;
      let len = this
        .side
        .with(|cb| {
          let body = cb.body_mut(kind)?;
          *body = bytes;
          let len = body.len();
          if let Some(h) = cb.headers_mut(headers) {
            h.set_in_place_num(b"content-length", len as u64);
          }
          Some(len)
        })?
        .ok_or_else(dead)?;
      Ok(len as f64)
    });
  }
}

/// A struct of metadata, or the filter context.
struct MetadataMap(Owner, Struct);

impl UserData for MetadataMap {
  fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
    methods.add_method("get", |lua, this, args: MultiValue| {
      this.0.check()?;
      let key = string_arg(&args, 0, "get")?;
      match this.1.fields.get(&*String::from_utf8_lossy(&key)) {
        Some(v) => value(to_lua(lua, v)?, lua),
        None => nothing(),
      }
    });
    methods.add_meta_method("__pairs", |lua, this, ()| {
      this.0.check()?;
      let entries: Vec<(String, ProtoValue)> = this
        .1
        .fields
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
      let next = Cell::new(0);
      lua.create_function(move |lua, _: MultiValue| {
        let i = next.get();
        let Some((k, v)) = entries.get(i) else {
          return nothing();
        };
        next.set(i + 1);
        Ok(MultiValue::from_vec(vec![
          Value::String(lua.create_string(k)?),
          to_lua(lua, v)?,
        ]))
      })
    });
  }
}

/// `streamInfo()`.
struct StreamInfoObject(Owner);

fn address(a: Option<std::net::SocketAddr>) -> String {
  a.map(|a| a.to_string()).unwrap_or_default()
}

impl UserData for StreamInfoObject {
  fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
    fn info<R>(
      this: &StreamInfoObject,
      f: impl FnOnce(&crate::filter::StreamInfo<'_>) -> R,
    ) -> mlua::Result<R> {
      this
        .0
        .with(|cb| cb.stream_info().map(|i| f(&i)))?
        .ok_or_else(dead)
    }
    methods.add_method("protocol", |_, this, ()| {
      info(this, |i| {
        if i.http2 {
          "HTTP/2"
        } else if i.http10 {
          "HTTP/1.0"
        } else {
          "HTTP/1.1"
        }
      })
    });
    methods.add_method("downstreamLocalAddress", |_, this, ()| {
      info(this, |i| address(i.local))
    });
    methods.add_method("downstreamDirectLocalAddress", |_, this, ()| {
      info(this, |i| address(i.direct_local))
    });
    methods.add_method("downstreamRemoteAddress", |_, this, ()| {
      info(this, |i| address(i.remote))
    });
    methods.add_method("downstreamDirectRemoteAddress", |_, this, ()| {
      info(this, |i| address(i.direct_remote))
    });
    methods.add_method("requestedServerName", |_, this, ()| {
      info(this, |i| i.requested_server_name.to_string())
    });
    methods.add_method("routeName", |_, this, ()| {
      info(this, |i| i.route_name.unwrap_or_default().to_string())
    });
    methods.add_method("virtualClusterName", |_, this, ()| {
      info(this, |i| {
        i.virtual_cluster_name.unwrap_or_default().to_string()
      })
    });
    methods.add_method("drainConnectionUponCompletion", |_, this, ()| {
      this.0.with(|cb| cb.drain_connection_upon_completion())
    });
    methods.add_method("dynamicMetadata", |_, this, ()| {
      Ok(DynamicMetadata(this.0.clone()))
    });
    methods.add_method("dynamicTypedMetadata", |_, this, args: MultiValue| {
      let ns = string_arg(&args, 0, "dynamicTypedMetadata")?;
      let ns = String::from_utf8_lossy(&ns).into_owned();
      let found = this.0.with(|cb| {
        cb.dynamic_metadata()
          .is_some_and(|m| m.typed_filter_metadata.contains_key(&ns))
      })?;
      if found {
        return Err(error("dynamicTypedMetadata() is not supported by HCM v2"));
      }
      Ok(Value::Nil)
    });
    methods.add_method("filterState", |_, this, ()| {
      Ok(FilterStateObject(this.0.clone()))
    });
    methods.add_method("downstreamSslConnection", |lua, this, ()| {
      let tls = info(this, |i| i.certificates.cloned())?;
      match tls {
        Some(c) => Ok(Value::UserData(
          lua.create_userdata(Ssl(this.0.clone(), c))?,
        )),
        None => Ok(Value::Nil),
      }
    });
  }
}

/// `streamInfo():dynamicMetadata()`.
struct DynamicMetadata(Owner);

impl UserData for DynamicMetadata {
  fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
    methods.add_method("get", |lua, this, args: MultiValue| {
      let ns = string_arg(&args, 0, "get")?;
      let ns = String::from_utf8_lossy(&ns).into_owned();
      let s = this.0.with(|cb| {
        cb.dynamic_metadata()
          .and_then(|m| m.filter_metadata.get(&ns).cloned())
      })?;
      match s {
        Some(s) => value(struct_table(lua, &s)?, lua),
        None => nothing(),
      }
    });
    methods.add_method("set", |_, this, args: MultiValue| {
      if this.0.iterating.get() & ITER_DYNAMIC_METADATA != 0 {
        return Err(error(
          "dynamic metadata map cannot be modified while iterating",
        ));
      }
      let ns = string_arg(&args, 0, "set")?;
      let key = string_arg(&args, 1, "set")?;
      let kind = from_lua(args.get(2).unwrap_or(&Value::Nil))?;
      let ns = String::from_utf8_lossy(&ns).into_owned();
      let key = String::from_utf8_lossy(&key).into_owned();
      this.0.with(|cb| {
        if let Some(m) = cb.dynamic_metadata_mut() {
          crate::metadata::set(m, &ns, &key, kind);
        }
      })
    });
    methods.add_meta_method("__pairs", |lua, this, ()| {
      if this.0.iterating.get() & ITER_DYNAMIC_METADATA != 0 {
        return Err(error(
          "cannot create a second iterator before completing the first",
        ));
      }
      let entries: Vec<(String, Struct)> = this.0.with(|cb| {
        cb.dynamic_metadata()
          .map(|m| {
            m.filter_metadata
              .iter()
              .map(|(k, v)| (k.clone(), v.clone()))
              .collect()
          })
          .unwrap_or_default()
      })?;
      this
        .0
        .iterating
        .set(this.0.iterating.get() | ITER_DYNAMIC_METADATA);
      let side = this.0.clone();
      let next = Cell::new(0);
      lua.create_function(move |lua, _: MultiValue| {
        let i = next.get();
        let Some((k, v)) = entries.get(i) else {
          side
            .iterating
            .set(side.iterating.get() & !ITER_DYNAMIC_METADATA);
          return nothing();
        };
        next.set(i + 1);
        Ok(MultiValue::from_vec(vec![
          Value::String(lua.create_string(k)?),
          Value::Table(struct_table(lua, v)?),
        ]))
      })
    });
  }
}

/// `streamInfo():filterState()`.
struct FilterStateObject(Owner);

impl UserData for FilterStateObject {
  fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
    methods.add_method("get", |lua, this, args: MultiValue| {
      let key = string_arg(&args, 0, "get")?;
      let key = String::from_utf8_lossy(&key).into_owned();
      let v = this
        .0
        .with(|cb| cb.filter_state().and_then(|s| s.serialized(&key)))?;
      match v {
        Some(v) => value(lua.create_string(v)?, lua),
        None => value(Value::Nil, lua),
      }
    });
  }
}

/// `connection()`.
struct Connection(Owner);

impl UserData for Connection {
  fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
    methods.add_method("ssl", |lua, this, ()| {
      let tls = this
        .0
        .with(|cb| cb.stream_info().and_then(|i| i.certificates.cloned()))?;
      match tls {
        Some(c) => Ok(Value::UserData(
          lua.create_userdata(Ssl(this.0.clone(), c))?,
        )),
        None => Ok(Value::Nil),
      }
    });
  }
}

/// `connectionStreamInfo()`: the connection has no dynamic metadata of its own.
struct ConnectionStreamInfo(Owner);

impl UserData for ConnectionStreamInfo {
  fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
    methods.add_method("dynamicMetadata", |_, this, ()| {
      this.0.with(|_| ())?;
      Ok(MetadataMap(this.0.clone(), Struct::default()))
    });
    methods.add_method("dynamicTypedMetadata", |_, _, _: MultiValue| Ok(Value::Nil));
  }
}

/// A TLS connection.
struct Ssl(Owner, crate::request_headers::Certificates);

impl UserData for Ssl {
  fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
    use crate::request_headers::Certificates;
    fn add<M: UserDataMethods<Ssl>, R: mlua::IntoLua + 'static>(
      methods: &mut M,
      name: &str,
      f: fn(&Lua, &Certificates) -> mlua::Result<R>,
    ) {
      methods.add_method(name, move |lua, this, ()| {
        this.0.check()?;
        f(lua, &this.1)
      });
    }
    fn list(lua: &Lua, values: &[String]) -> mlua::Result<Table> {
      let t = lua.create_table()?;
      for (i, v) in values.iter().enumerate() {
        t.raw_set(i + 1, v.as_str())?;
      }
      Ok(t)
    }
    add(methods, "peerCertificatePresented", |_, c| {
      Ok(!c.peer_certificate.is_empty())
    });
    add(methods, "sha256PeerCertificateDigest", |_, c| {
      Ok(c.peer_digest.clone())
    });
    add(methods, "subjectPeerCertificate", |_, c| {
      Ok(c.peer_subject.clone())
    });
    add(methods, "issuerPeerCertificate", |_, c| {
      Ok(c.peer_issuer.clone())
    });
    add(methods, "subjectLocalCertificate", |_, c| {
      Ok(c.local_subject.clone())
    });
    add(methods, "uriSanPeerCertificate", |lua, c| {
      list(lua, &c.peer_uri_sans)
    });
    add(methods, "uriSanLocalCertificate", |lua, c| {
      list(lua, &c.local_uri_sans)
    });
    add(methods, "dnsSansPeerCertificate", |lua, c| {
      list(lua, &c.peer_dns_sans)
    });
    add(methods, "tlsVersion", |_, c| Ok(c.tls_version.clone()));
    add(methods, "urlEncodedPemEncodedPeerCertificate", |_, c| {
      Ok(url_encode(&c.peer_certificate))
    });
    add(methods, "serialNumberPeerCertificate", |_, c| {
      Ok(
        c.peer_certificate_details()
          .map(|d| d.serial.clone())
          .unwrap_or_default(),
      )
    });
    // Seconds since the epoch, 0 without a peer certificate.
    add(methods, "validFromPeerCertificate", |_, c| {
      Ok(
        c.peer_certificate_details()
          .and_then(|d| d.not_before)
          .unwrap_or(0),
      )
    });
    add(methods, "expirationPeerCertificate", |_, c| {
      Ok(
        c.peer_certificate_details()
          .and_then(|d| d.not_after)
          .unwrap_or(0),
      )
    });
    add(methods, "oidsPeerCertificate", |lua, c| {
      list(
        lua,
        c.peer_certificate_details()
          .map_or(&[][..], |d| &d.extension_oids),
      )
    });
    methods.add_method("parsedSubjectPeerCertificate", |lua, this, ()| {
      this.0.check()?;
      match this.1.peer_certificate_details() {
        Some(d) => Ok(Value::UserData(lua.create_userdata(ParsedName(
          this.0.clone(),
          d.common_name.clone(),
          d.organization_names.clone(),
        ))?)),
        None => Ok(Value::Nil),
      }
    });
  }
}

/// `ParsedX509NameWrapper`: a subject's common name and organization names.
struct ParsedName(Owner, String, Vec<String>);

impl UserData for ParsedName {
  fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
    methods.add_method("commonName", |_, this, ()| {
      this.0.check()?;
      Ok(this.1.clone())
    });
    methods.add_method("organizationName", |lua, this, ()| {
      this.0.check()?;
      let t = lua.create_table()?;
      for (i, v) in this.2.iter().enumerate() {
        t.raw_set(i + 1, v.as_str())?;
      }
      Ok(t)
    });
  }
}

/// `absl`'s URL encoding of a PEM certificate, as `urlEncodedPemEncodedPeerCertificate` gives it.
fn url_encode(pem: &str) -> String {
  let mut out = String::new();
  for b in pem.bytes() {
    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
      out.push(b as char);
    } else {
      out.push_str(&format!("%{b:02X}"));
    }
  }
  out
}

/// The first `n` bytes of `s`, as many as it has.
fn prefix(s: &[u8], n: i64) -> &[u8] {
  &s[.. usize::try_from(n).unwrap_or(0).min(s.len())]
}

/// `importPublicKey(keyder, keyderLength)`: until the coroutine stops, the key of the first call,
/// whatever later calls give.
fn import_public_key(lua: &Lua, side: &Rc<Side>, args: MultiValue) -> mlua::Result<MultiValue> {
  let der = string_arg(&args, 0, "importPublicKey")?;
  let n = integer_arg(&args, 1, "importPublicKey")?;
  let epoch = side.epoch.get();
  let mut given = side.public_key.borrow_mut();
  let key = match &*given {
    Some((e, key)) if *e == epoch => key.clone(),
    _ => {
      // The wrapper has all of the string, and the key is under its first `n` bytes.
      let key = match super::crypto::import_public_key_der(prefix(&der, n)) {
        Some(parsed) => {
          let mut keys = side.public_keys.borrow_mut();
          keys.insert(prefix(&der, n).to_vec(), parsed);
          der
        },
        None => Vec::new(),
      };
      *given = Some((epoch, key.clone()));
      key
    },
  };
  one(lua, PublicKey(Owner::of(side), key))
}

/// `verifySignature(hashFunction, pubkey, signature, signatureLength, data, dataLength)`: true and
/// nil, or false and why not.
fn verify_signature(lua: &Lua, side: &Rc<Side>, args: MultiValue) -> mlua::Result<MultiValue> {
  const F: &str = "verifySignature";
  let hash = string_arg(&args, 0, F)?;
  let key = string_arg(&args, 1, F)?;
  let keys = side.public_keys.borrow();
  let Some(key) = keys.get(&key) else {
    return Err(error("invalid public key"));
  };
  let signature = string_arg(&args, 2, F)?;
  let signature_len = integer_arg(&args, 3, F)?;
  let text = string_arg(&args, 4, F)?;
  let text_len = integer_arg(&args, 5, F)?;
  let outcome = super::crypto::verify_signature(
    &String::from_utf8_lossy(&hash),
    key,
    prefix(&signature, signature_len),
    prefix(&text, text_len),
  );
  let (ok, message) = match outcome {
    Ok(()) => (true, Value::Nil),
    Err(e) => (false, Value::String(lua.create_string(e)?)),
  };
  Ok(MultiValue::from_vec(vec![Value::Boolean(ok), message]))
}

/// `PublicKeyWrapper`, of the key's bytes, or of none for a key that did not parse.
struct PublicKey(Owner, Vec<u8>);

impl UserData for PublicKey {
  fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
    methods.add_method("get", |lua, this, _: MultiValue| {
      this.0.check()?;
      match this.1.is_empty() {
        true => Ok(Value::Nil),
        false => Ok(Value::String(lua.create_string(&this.1)?)),
      }
    });
  }
}

/// `route()`.
struct Route(Owner);

impl UserData for Route {
  fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
    methods.add_method("metadata", |_, this, args: MultiValue| {
      let ns = opt_string_arg(&args, 0, "metadata")?.unwrap_or_default();
      let ns = if ns.is_empty() {
        this.0.stream.config.filter_name.to_string()
      } else {
        String::from_utf8_lossy(&ns).into_owned()
      };
      let s = this.0.with(|cb| {
        cb.route_metadata()
          .and_then(|m| m.filter_metadata.get(&ns).cloned())
      })?;
      Ok(MetadataMap(this.0.clone(), s.unwrap_or_default()))
    });
  }
}

/// `virtualHost()`.
struct VirtualHost(Owner);

impl UserData for VirtualHost {
  fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
    methods.add_method("metadata", |_, this, ()| {
      let ns = this.0.stream.config.filter_name.clone();
      let s = this.0.with(|cb| {
        cb.stream_info()
          .and_then(|i| i.virtual_host_metadata)
          .and_then(|m| m.filter_metadata.get(&*ns).cloned())
      })?;
      Ok(MetadataMap(this.0.clone(), s.unwrap_or_default()))
    });
  }
}
