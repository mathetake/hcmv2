//! `envoy.filters.http.lua`: a script's `envoy_on_request` and `envoy_on_response`, each run in a
//! coroutine of the LuaJIT state that each thread builds for the script, as Envoy's Lua filter
//! does.
//!
//! A coroutine waits for what the script asks of the stream, such as the whole body or the
//! response of an HTTP call: the hook that runs it holds the stream back, and the coroutine is
//! resumed once that comes.

mod api;
mod crypto;
#[cfg(test)]
mod tests;

use crate::filter::{
  DataStatus,
  Direction,
  FilterCallbacks,
  HeadersStatus,
  HttpCalloutResult,
  HttpFilter,
  HttpFilterFactory,
  RouteConfig,
  TrailersStatus,
};
use crate::filters::FactoryContext;
use crate::metrics::Counter;
use api::{Side, Stream, Wait};
use envoy_proxy_dynamic_modules_rust_sdk::envoy_log_error;
use envoy_types::pb::envoy::config::core::v3::DataSource;
use envoy_types::pb::google::protobuf::Struct;
use mlua::{AnyUserData, Function, Lua, MultiValue, RegistryKey, Thread};
use prost::Message;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex, Weak};

pub const TYPE_URL: &str = "type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua";
pub const ROUTE_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.lua.v3.LuaPerRoute";

/// `envoy.extensions.filters.http.lua.v3.Lua`, with the fields `envoy-types` does not have.
#[derive(Clone, PartialEq, prost::Message)]
struct LuaProto {
  #[prost(string, tag = "1")]
  inline_code: String,
  #[prost(map = "string, message", tag = "2")]
  source_codes: HashMap<String, DataSource>,
  #[prost(message, optional, tag = "3")]
  default_source_code: Option<DataSource>,
  #[prost(string, tag = "4")]
  stat_prefix: String,
  #[prost(message, optional, tag = "5")]
  clear_route_cache: Option<bool>,
  #[prost(message, optional, tag = "6")]
  filter_context: Option<Struct>,
  #[prost(string, repeated, tag = "7")]
  package_paths: Vec<String>,
  #[prost(string, repeated, tag = "8")]
  package_cpaths: Vec<String>,
  #[prost(string, tag = "9")]
  shared_vm_id: String,
}

/// `envoy.extensions.filters.http.lua.v3.LuaPerRoute`.
#[derive(Clone, PartialEq, prost::Message)]
struct LuaPerRouteProto {
  #[prost(oneof = "Override", tags = "1, 2, 3")]
  r#override: Option<Override>,
  #[prost(message, optional, tag = "4")]
  filter_context: Option<Struct>,
  #[prost(string, repeated, tag = "5")]
  package_paths: Vec<String>,
  #[prost(string, repeated, tag = "6")]
  package_cpaths: Vec<String>,
  #[prost(string, tag = "7")]
  shared_vm_id: String,
}

#[derive(Clone, PartialEq, prost::Oneof)]
enum Override {
  #[prost(bool, tag = "1")]
  Disabled(bool),
  #[prost(string, tag = "2")]
  Name(String),
  #[prost(message, tag = "3")]
  SourceCode(DataSource),
}

/// A script, with the search paths of its `require`s. Each thread loads it into a state of its
/// own the first time one of its streams runs it, as long as a configuration has it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Script {
  code: Vec<u8>,
  path: String,
  cpath: String,
  /// The `shared_vm_id` that shares the script's states, if any.
  shared: String,
}

/// The scripts of a `shared_vm_id`, which every configuration that has the same script with the
/// same id and search paths uses.
static SHARED: Mutex<Vec<Weak<Script>>> = Mutex::new(Vec::new());

impl Script {
  /// `createPerLuaCodeSetup`: loads the script once to check it.
  fn new(
    code: Vec<u8>,
    paths: &[String],
    cpaths: &[String],
    shared: &str,
  ) -> Result<Arc<Script>, String> {
    let script = Script {
      code,
      path: paths.join(";"),
      cpath: cpaths.join(";"),
      shared: shared.to_string(),
    };
    if !script.shared.is_empty() {
      let mut all = SHARED.lock().unwrap();
      all.retain(|s| s.strong_count() > 0);
      if let Some(s) = all.iter().filter_map(Weak::upgrade).find(|s| **s == script) {
        return Ok(s);
      }
      State::load(&script)?;
      let script = Arc::new(script);
      all.push(Arc::downgrade(&script));
      return Ok(script);
    }
    State::load(&script)?;
    Ok(Arc::new(script))
  }
}

/// The state of a thread for a script, and its hooks.
pub(crate) struct State {
  lua: Lua,
  /// `envoy_on_request` and `envoy_on_response`, kept as Envoy keeps them: in the registry, from
  /// which each stream takes a handle of its own.
  on_request: Option<RegistryKey>,
  on_response: Option<RegistryKey>,
}

thread_local! {
  /// The states of this thread, by the script they are for.
  static STATES: RefCell<Vec<(Weak<Script>, Rc<State>)>> = const { RefCell::new(Vec::new()) };
}

/// The message of a Lua error, as `lua_tostring` gives it.
fn message(e: &mlua::Error) -> String {
  match e {
    mlua::Error::SyntaxError { message, .. } => message.clone(),
    mlua::Error::RuntimeError(m) => m.clone(),
    mlua::Error::CallbackError { cause, .. } => message(cause),
    mlua::Error::WithContext { cause, .. } => message(cause),
    e => e.to_string(),
  }
}

impl State {
  /// A state with all of the standard libraries, as `luaL_openlibs` opens them, that has run the
  /// script.
  fn load(script: &Script) -> Result<Lua, String> {
    // SAFETY: the `debug` and `ffi` libraries are open to the script, as Envoy opens them.
    let lua = unsafe { Lua::unsafe_new() };
    // LuaJIT keeps the buffers of the traces it records through pointers below their start, so
    // LeakSanitizer takes them for leaks: a fuzz target runs the scripts in the interpreter.
    #[cfg(fuzzing)]
    lua.load("jit.off()").exec().map_err(|e| e.to_string())?;
    let prepend = |field: &str, patterns: &str| -> mlua::Result<()> {
      if patterns.is_empty() {
        return Ok(());
      }
      let package: mlua::Table = lua.globals().get("package")?;
      let existing: Option<mlua::LuaString> = package.get(field)?;
      let updated = match existing {
        Some(e) => format!("{patterns};{}", e.to_string_lossy()),
        None => patterns.to_string(),
      };
      package.set(field, updated)
    };
    prepend("path", &script.path).map_err(|e| e.to_string())?;
    prepend("cpath", &script.cpath).map_err(|e| e.to_string())?;
    // A fuzz target's scripts come from its input: they get no files, processes, C functions or
    // native code, and a script that runs on and on fails.
    #[cfg(fuzzing)]
    {
      lua
        .load("os, io, package, require, dofile, loadfile, load, loadstring, debug, ffi, jit = nil")
        .exec()
        .map_err(|e| e.to_string())?;
      lua
        .set_global_hook(
          mlua::HookTriggers::new().every_nth_instruction(1 << 20),
          |_, _| Err(mlua::Error::runtime("the script runs too long")),
        )
        .map_err(|e| e.to_string())?;
    }
    // `luaL_dostring`: the code up to a NUL, named by itself.
    let code = script.code.split(|b| *b == 0).next().unwrap_or_default();
    let chunk = lua
      .load(code)
      .set_name(String::from_utf8_lossy(code).into_owned());
    #[cfg(fuzzing)]
    let chunk = chunk.set_mode(mlua::chunk::ChunkMode::Text);
    chunk
      .exec()
      .map_err(|e| format!("script load error: {}", message(&e)))?;
    Ok(lua)
  }

  fn new(script: &Script) -> Result<State, String> {
    let lua = State::load(script)?;
    let hook = |name: &str| match lua.globals().get::<mlua::Value>(name) {
      Ok(mlua::Value::Function(f)) => lua
        .create_registry_value(f)
        .map(Some)
        .map_err(|e| e.to_string()),
      _ => Ok(None),
    };
    let on_request = hook("envoy_on_request")?;
    let on_response = hook("envoy_on_response")?;
    if on_request.is_some() || on_response.is_some() {
      api::register(&lua).map_err(|e| e.to_string())?;
    }
    Ok(State {
      lua,
      on_request,
      on_response,
    })
  }

  /// This thread's state for `script`.
  fn of(script: &Arc<Script>) -> Result<Rc<State>, String> {
    STATES.with(|states| {
      let mut states = states.borrow_mut();
      states.retain(|(s, _)| s.strong_count() > 0);
      if let Some((_, state)) = states
        .iter()
        .find(|(s, _)| std::ptr::eq(s.as_ptr(), Arc::as_ptr(script)))
      {
        return Ok(state.clone());
      }
      let state = Rc::new(State::new(script)?);
      states.push((Arc::downgrade(script), state.clone()));
      Ok(state)
    })
  }
}

struct Stats {
  errors: Counter,
  executions: Counter,
}

pub(crate) struct Config {
  default: Option<Arc<Script>>,
  named: HashMap<String, Arc<Script>>,
  clear_route_cache: bool,
  filter_context: Arc<Struct>,
  stats: Stats,
  /// The filter's name, under which the route's metadata is the script's.
  filter_name: Arc<str>,
}

/// What a route has the filter do.
enum Choice {
  /// The filter's own script.
  Default,
  Disabled,
  /// A script of `source_codes`.
  Name(String),
  Code(Arc<Script>),
}

pub(crate) struct PerRoute {
  choice: Choice,
  filter_context: Option<Arc<Struct>>,
}

fn check_paths(message: &str, field: &str, paths: &[String]) -> Result<(), String> {
  match paths.iter().position(String::is_empty) {
    Some(i) => Err(format!(
      "{message}ValidationError.{field}[{i}]: value length must be at least 1 characters"
    )),
    None => Ok(()),
  }
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = LuaProto::decode(config).map_err(|e| e.to_string())?;
  check_paths("Lua", "PackagePaths", &c.package_paths)?;
  check_paths("Lua", "PackageCpaths", &c.package_cpaths)?;
  if !c.inline_code.is_empty() {
    return Err(crate::deprecated::unsupported(
      "envoy.extensions.filters.http.lua.v3.Lua.inline_code",
    ));
  }
  let script = |source: &DataSource| {
    let code = crate::data_source::read(source, true, 0)?;
    Script::new(code, &c.package_paths, &c.package_cpaths, &c.shared_vm_id)
  };
  let default = c.default_source_code.as_ref().map(script).transpose()?;
  let mut named = HashMap::new();
  for (name, source) in &c.source_codes {
    named.insert(name.clone(), script(source)?);
  }
  // `statPrefixJoin` of `lua.` and the filter's prefix with each name.
  let prefix = match c.stat_prefix.as_str() {
    "" => "lua.".to_string(),
    p if p.ends_with('.') => format!("lua.{p}"),
    p => format!("lua.{p}."),
  };
  Ok(Box::new(Factory(Arc::new(Config {
    default,
    named,
    clear_route_cache: c.clear_route_cache.unwrap_or(true),
    filter_context: Arc::new(c.filter_context.unwrap_or_default()),
    stats: Stats {
      errors: ctx.counter(&format!("{prefix}errors")),
      executions: ctx.counter(&format!("{prefix}executions")),
    },
    filter_name: ctx.filter_name.into(),
  }))))
}

pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let c = LuaPerRouteProto::decode(config).map_err(|e| e.to_string())?;
  check_paths("LuaPerRoute", "PackagePaths", &c.package_paths)?;
  check_paths("LuaPerRoute", "PackageCpaths", &c.package_cpaths)?;
  let choice = match c.r#override {
    None => Choice::Default,
    Some(Override::Disabled(false)) => {
      return Err("LuaPerRouteValidationError.Disabled: value must equal true".to_string());
    },
    Some(Override::Disabled(true)) => Choice::Disabled,
    Some(Override::Name(n)) if n.is_empty() => {
      return Err(
        "LuaPerRouteValidationError.Name: value length must be at least 1 characters".to_string(),
      );
    },
    Some(Override::Name(n)) => Choice::Name(n),
    Some(Override::SourceCode(source)) => {
      let code = crate::data_source::read(&source, true, 0)?;
      Choice::Code(Script::new(
        code,
        &c.package_paths,
        &c.package_cpaths,
        &c.shared_vm_id,
      )?)
    },
  };
  Ok(Arc::new(PerRoute {
    choice,
    filter_context: c.filter_context.map(Arc::new),
  }))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      stream: Rc::new(Stream::new(self.0.clone())),
      config: self.0.clone(),
      request: None,
      response: None,
    })
  }
}

/// A script's hook running for one direction.
struct Run {
  side: Rc<Side>,
  thread: Thread,
  /// The state the thread is of.
  state: Rc<State>,
}

struct Filter {
  config: Arc<Config>,
  stream: Rc<Stream>,
  request: Option<Run>,
  response: Option<Run>,
}

impl Filter {
  fn run(&mut self, dir: Direction) -> &mut Option<Run> {
    match dir {
      Direction::Decode => &mut self.request,
      Direction::Encode => &mut self.response,
    }
  }

  /// `getPerLuaCodeSetup`: the script of the most specific route configuration, else the
  /// filter's.
  fn script(&self, cb: &mut dyn FilterCallbacks) -> Option<Arc<Script>> {
    let route = cb.route_config();
    let per_route = route.as_ref().and_then(|r| r.downcast_ref::<PerRoute>());
    *self.stream.filter_context.borrow_mut() = per_route.and_then(|r| r.filter_context.clone());
    match per_route.map(|r| &r.choice) {
      Some(Choice::Disabled) => None,
      Some(Choice::Name(name)) => self.config.named.get(name).cloned(),
      Some(Choice::Code(script)) => Some(script.clone()),
      Some(Choice::Default) | None => self.config.default.clone(),
    }
  }

  /// `scriptError`: counts and logs the error, and drops both of the hooks' coroutines.
  fn script_error(&mut self, e: &mlua::Error) {
    self.config.stats.errors.inc();
    envoy_log_error!("script log: {}", message(e));
    for run in [self.request.take(), self.response.take()]
      .into_iter()
      .flatten()
    {
      run.side.destroy();
    }
  }

  /// Resumes the coroutine of `dir` with `args`, while `cb` is the stream's.
  fn resume(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    dir: Direction,
    args: impl FnOnce(&Lua, &Rc<Side>) -> mlua::Result<MultiValue>,
  ) -> Result<(), mlua::Error> {
    let Some(run) = self.run(dir).as_ref() else {
      return Ok(());
    };
    let (side, thread, state) = (run.side.clone(), run.thread.clone(), run.state.clone());
    let stream = self.stream.clone();
    let _running = stream.enter(cb);
    side.set_alive(true);
    side.set_wait(Wait::Running);
    let result = args(&state.lua, &side).and_then(|a| thread.resume::<MultiValue>(a));
    side.mark_dead();
    result.map(|_| ())
  }

  fn headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    dir: Direction,
    end_stream: bool,
  ) -> HeadersStatus {
    let Some(script) = self.script(cb) else {
      return HeadersStatus::Continue;
    };
    let state = match State::of(&script) {
      Ok(state) => state,
      Err(e) => {
        envoy_log_error!("{e}");
        return HeadersStatus::Continue;
      },
    };
    let hook = match dir {
      Direction::Decode => state.on_request.as_ref(),
      Direction::Encode => state.on_response.as_ref(),
    };
    let Some(hook) = hook else {
      return HeadersStatus::Continue;
    };
    let thread = match state
      .lua
      .registry_value::<Function>(hook)
      .and_then(|hook| state.lua.create_thread(hook))
    {
      Ok(t) => t,
      Err(e) => {
        self.script_error(&e);
        return HeadersStatus::Continue;
      },
    };
    let side = Rc::new(Side::new(self.stream.clone(), dir, end_stream));
    *self.run(dir) = Some(Run {
      side: side.clone(),
      thread,
      state,
    });
    self.config.stats.executions.inc();
    let result = self.resume(cb, dir, |lua, side| {
      let handle: AnyUserData = lua.create_userdata(api::Handle(side.clone()))?;
      Ok(MultiValue::from_vec(vec![mlua::Value::UserData(handle)]))
    });
    if let Err(e) = result {
      self.script_error(&e);
      return HeadersStatus::Continue;
    }
    match side.wait() {
      Wait::Body | Wait::HttpCall | Wait::Responded => HeadersStatus::StopIteration,
      _ => {
        side.set_headers_continued();
        HeadersStatus::Continue
      },
    }
  }

  fn data(&mut self, cb: &mut dyn FilterCallbacks, dir: Direction, end_stream: bool) -> DataStatus {
    let Some(side) = self.run(dir).as_ref().map(|r| r.side.clone()) else {
      return DataStatus::Continue;
    };
    side.set_end_stream(end_stream);
    side.set_saw_body();
    let result = match side.wait() {
      Wait::BodyChunk => self.resume(cb, dir, move |lua, side| {
        let ud = lua.create_userdata(api::Buffer::chunk(side))?;
        Ok(MultiValue::from_vec(vec![mlua::Value::UserData(ud)]))
      }),
      Wait::Body if end_stream => {
        api::buffer_received(cb, dir);
        self.resume(cb, dir, api::body)
      },
      Wait::Trailers if end_stream => self.resume(cb, dir, |_, _| Ok(MultiValue::new())),
      _ => Ok(()),
    };
    if let Err(e) = result {
      self.script_error(&e);
      return DataStatus::Continue;
    }
    match side.wait() {
      Wait::HttpCall => DataStatus::StopIterationAndWatermark,
      Wait::Body => DataStatus::StopIterationAndBuffer,
      Wait::Responded => DataStatus::StopIterationNoBuffer,
      _ => {
        side.set_headers_continued();
        DataStatus::Continue
      },
    }
  }

  fn trailers(&mut self, cb: &mut dyn FilterCallbacks, dir: Direction) -> TrailersStatus {
    let Some(side) = self.run(dir).as_ref().map(|r| r.side.clone()) else {
      return TrailersStatus::Continue;
    };
    side.set_end_stream(true);
    side.set_trailers();
    let mut result = match side.wait() {
      Wait::BodyChunk => self.resume(cb, dir, |_, _| Ok(MultiValue::new())),
      Wait::Body => self.resume(cb, dir, api::body),
      _ => Ok(()),
    };
    if result.is_ok() && side.wait() == Wait::Trailers {
      result = self.resume(cb, dir, api::trailers);
    }
    if let Err(e) = result {
      self.script_error(&e);
      return TrailersStatus::Continue;
    }
    match side.wait() {
      Wait::HttpCall | Wait::Responded => TrailersStatus::StopIteration,
      _ => {
        side.set_headers_continued();
        TrailersStatus::Continue
      },
    }
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    self.headers(cb, Direction::Decode, end_stream)
  }

  fn on_request_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    self.data(cb, Direction::Decode, end_stream)
  }

  fn on_request_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    self.trailers(cb, Direction::Decode)
  }

  fn on_response_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    self.headers(cb, Direction::Encode, end_stream)
  }

  fn on_response_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    self.data(cb, Direction::Encode, end_stream)
  }

  fn on_response_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    self.trailers(cb, Direction::Encode)
  }

  fn on_http_callout_done(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    callout_id: u64,
    result: HttpCalloutResult,
  ) {
    let Some(call) = self.stream.take_call(callout_id) else {
      return;
    };
    let Some(dir) = call.direction else {
      return;
    };
    let waiting = self
      .run(dir)
      .as_ref()
      .is_some_and(|r| r.side.wait() == Wait::HttpCall);
    if !waiting {
      return;
    }
    let result = self.resume(cb, dir, |lua, _| api::http_response(lua, &call, result));
    if let Err(e) = &result {
      self.script_error(e);
    }
    let running = match self.run(dir) {
      Some(run) => run.side.wait() == Wait::Running,
      None => result.is_err(),
    };
    if running {
      if let Some(run) = self.run(dir) {
        run.side.set_headers_continued();
      }
      match dir {
        Direction::Decode => cb.continue_decoding(),
        Direction::Encode => cb.continue_encoding(),
      }
    }
  }
}

impl Drop for Filter {
  fn drop(&mut self) {
    for run in [self.request.take(), self.response.take()]
      .into_iter()
      .flatten()
    {
      run.side.destroy();
    }
  }
}
