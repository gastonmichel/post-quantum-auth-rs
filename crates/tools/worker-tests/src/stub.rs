//! Fakes for the functions of the Workers runtime. Thus no test reads the real clock or real
//! entropy, and no test uses the network or waits.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use worker::js_sys::{Array, Function, Object, Promise, Reflect, Uint8Array, global};
use worker::wasm_bindgen::closure::Closure;
use worker::wasm_bindgen::{JsCast as _, JsValue};
use worker::wasm_bindgen_futures::JsFuture;
use worker::{Request, web_sys};

use crate::check::Check;

/// Gives the property `name` of `object`.
pub(crate) fn property(object: &JsValue, name: &str) -> Check<JsValue> {
    Reflect::get(object, &name.into()).map_err(|error| format!("{error:?}"))
}

/// Sets the property `name` of `object`.
pub(crate) fn set(object: &JsValue, name: &str, value: &JsValue) -> Check {
    match Reflect::set(object, &name.into(), value) {
        Ok(true) => Ok(()),
        result => Err(format!("the runtime did not set {name}: {result:?}")),
    }
}

/// Calls the method `name` of `object`.
pub(crate) fn call(object: &JsValue, name: &str, arguments: &[JsValue]) -> Check<JsValue> {
    let function: Function = property(object, name)?.dyn_into().map_err(text_of)?;
    let arguments: Array = arguments.iter().collect();
    function.apply(object, &arguments).map_err(text_of)
}

pub(crate) fn text_of(value: impl core::fmt::Debug) -> String {
    format!("{value:?}")
}

/// Gives `request` the raw text `url`, with its dot segments (ADP-1).
///
/// The constructor of `Request` parses its URL text, and it removes the dot segments. A Worker on
/// the real service gets a request that no constructor made, and its URL has them (ADP-5).
pub(crate) fn with_raw_url(request: Request, url: &str) -> Check<Request> {
    let request = web_sys::Request::try_from(request).map_err(text_of)?;
    let property = Object::new();
    set(&property, "value", &url.into())?;
    Object::define_property(&request, &"url".into(), &property);
    Ok(request.into())
}

/// Gives the bytes as a JavaScript value.
pub(crate) fn bytes(bytes: &[u8]) -> JsValue {
    Uint8Array::from(bytes).into()
}

/// A stream that gives its chunks one at a time.
pub(crate) struct Chunks {
    /// The `ReadableStream`.
    pub(crate) stream: JsValue,
    given: Rc<Cell<usize>>,
    _pull: Closure<dyn FnMut(JsValue) -> Result<(), JsValue>>,
}

impl Chunks {
    /// Gives the count of the chunks that the stream gave.
    pub(crate) fn count(&self) -> usize {
        self.given.get()
    }
}

/// What a stream does after its last chunk.
pub(crate) enum End {
    /// The stream closes.
    Close,
    /// The stream breaks.
    Break,
    /// The stream calls the function. Then it gives no chunk and does not close.
    Wait(Box<dyn Fn()>),
}

/// Makes a stream of `count` chunks with `size` bytes each.
pub(crate) fn chunks(count: usize, size: usize, end: End) -> Check<Chunks> {
    let given = Rc::new(Cell::new(0));
    let sent = Rc::clone(&given);
    let pull = Closure::<dyn FnMut(JsValue) -> Result<(), JsValue>>::new(move |controller| {
        let (name, arguments) = if sent.get() < count {
            sent.set(sent.get() + 1);
            ("enqueue", vec![bytes(&vec![b' '; size])])
        } else {
            match &end {
                End::Close => ("close", Vec::new()),
                End::Break => ("error", vec!["the connection is closed".into()]),
                End::Wait(call) => {
                    call();
                    return Ok(());
                }
            }
        };
        call(&controller, name, &arguments).map_err(JsValue::from)?;
        Ok(())
    });
    let source = Object::new();
    set(&source, "pull", pull.as_ref())?;
    let constructor: Function = property(&global(), "ReadableStream")?
        .dyn_into()
        .map_err(text_of)?;
    let stream = Reflect::construct(&constructor, &Array::of1(&source)).map_err(text_of)?;
    Ok(Chunks {
        stream,
        given,
        _pull: pull,
    })
}

type Call = dyn FnMut(JsValue, JsValue) -> Result<JsValue, JsValue>;

/// A function of the runtime that has a fake. The drop of this value puts the function back.
pub(crate) struct Fake {
    object: JsValue,
    name: &'static str,
    function: JsValue,
    _call: Closure<Call>,
}

impl Fake {
    /// Replaces the function `name` of `object` with `call`.
    pub(crate) fn new(
        object: &JsValue,
        name: &'static str,
        call: impl FnMut(JsValue, JsValue) -> Result<JsValue, JsValue> + 'static,
    ) -> Check<Self> {
        let function = property(object, name)?;
        let call = Closure::<Call>::new(call);
        set(object, name, call.as_ref())?;
        Ok(Self {
            object: object.clone(),
            name,
            function,
            _call: call,
        })
    }

    /// Replaces the function `name` of the global object with `call`.
    pub(crate) fn global(
        name: &'static str,
        call: impl FnMut(JsValue, JsValue) -> Result<JsValue, JsValue> + 'static,
    ) -> Check<Self> {
        Self::new(&global(), name, call)
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        // A failure here makes a later test fail, because the fake function no longer operates.
        drop(set(&self.object, self.name, &self.function));
    }
}

/// The state of the fake timers.
#[derive(Default)]
struct State {
    /// The times of the timers, in milliseconds.
    started: Vec<f64>,
    /// The functions that wait for their timer.
    handlers: Vec<Function>,
    /// The count of the timers that the code stopped.
    stopped: usize,
    /// Each timer ends immediately.
    fired: bool,
}

/// Fakes of `setTimeout` and `clearTimeout`. A timer ends only when the test calls [`Timers::fire`].
pub(crate) struct Timers {
    state: Rc<RefCell<State>>,
    _fakes: [Fake; 2],
}

impl Timers {
    pub(crate) fn new() -> Check<Self> {
        let state = Rc::<RefCell<State>>::default();
        let (started, stopped) = (Rc::clone(&state), Rc::clone(&state));
        let set = Fake::global("setTimeout", move |handler, time| {
            let handler: Function = handler.dyn_into()?;
            let mut state = started.borrow_mut();
            state.started.push(time.as_f64().unwrap_or(f64::NAN));
            if state.fired {
                drop(state);
                handler.call0(&JsValue::UNDEFINED)?;
            } else {
                state.handlers.push(handler);
            }
            Ok(1.into())
        })?;
        let clear = Fake::global("clearTimeout", move |_, _| {
            stopped.borrow_mut().stopped += 1;
            Ok(JsValue::UNDEFINED)
        })?;
        Ok(Self {
            state,
            _fakes: [set, clear],
        })
    }

    /// Gives the times of the timers, in milliseconds.
    pub(crate) fn started(&self) -> Vec<f64> {
        self.state.borrow().started.clone()
    }

    /// Gives the count of the timers that the code stopped.
    pub(crate) fn stopped(&self) -> usize {
        self.state.borrow().stopped
    }

    /// Ends each timer that waits now. A timer that starts later waits.
    pub(crate) fn end_current(&self) -> Check {
        let handlers = core::mem::take(&mut self.state.borrow_mut().handlers);
        for handler in handlers {
            handler.call0(&JsValue::UNDEFINED).map_err(text_of)?;
        }
        Ok(())
    }

    /// Gives a function that ends each timer, also a timer that starts later.
    pub(crate) fn fire(&self) -> impl Fn() + 'static {
        let state = Rc::clone(&self.state);
        move || {
            state.borrow_mut().fired = true;
            let handlers = core::mem::take(&mut state.borrow_mut().handlers);
            for handler in handlers {
                drop(handler.call0(&JsValue::UNDEFINED));
            }
        }
    }
}

/// A fake of the context of a request. It keeps the promises of `waitUntil`.
pub(crate) struct FakeContext {
    pub(crate) context: worker::Context,
    promises: Rc<RefCell<Vec<Promise>>>,
    _call: Closure<Call>,
}

impl FakeContext {
    pub(crate) fn new() -> Check<Self> {
        let promises = Rc::<RefCell<Vec<Promise>>>::default();
        let found = Rc::clone(&promises);
        let call = Closure::<Call>::new(move |promise: JsValue, _| {
            found.borrow_mut().push(promise.dyn_into()?);
            Ok(JsValue::UNDEFINED)
        });
        let object = Object::new();
        set(&object, "waitUntil", call.as_ref())?;
        Ok(Self {
            context: worker::Context::new(object.unchecked_into()),
            promises,
            _call: call,
        })
    }

    /// Gives the count of the promises that the context got, and waits for them.
    pub(crate) async fn complete(&self) -> Check<usize> {
        let promises = core::mem::take(&mut *self.promises.borrow_mut());
        let count = promises.len();
        for promise in promises {
            JsFuture::from(promise).await.map_err(text_of)?;
        }
        Ok(count)
    }
}
