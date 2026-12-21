//! The email transport of the Workers adapter for the `send_email` binding (ADP-19). The binding is
//! a fake that keeps each message. No test uses the binding of the runtime, and none sends an email.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use pqauth_core::mail::{DeliveryError, Email};
use pqauth_mail::connector::Sender;
use pqauth_mail::{EmailTransport as _, Envelope, RenderedEmail};
use pqauth_testkit::mail::one_message_of_each_type;
use pqauth_workers::SendEmailTransport;
use serde_json::{Value as Json, json};
use worker::Env;
use worker::js_sys::{Error, Function, JSON, Object, Promise, global};
use worker::wasm_bindgen::{JsCast as _, JsValue};
use worker::wasm_bindgen_futures::JsFuture;

use crate::adapter_ports::completes;
use crate::check::{Check, equal};
use crate::database::message;
use crate::kernel_races::text;
use crate::serve::Context;
use crate::stub::{Fake, Timers, property, set, text_of};

/// The name of the binding in the fake environment.
const BINDING: &str = "EMAIL";

/// The address that the default envelope has.
const RECIPIENT: &str = "ada@example.com";

/// The link of the test message. No `Debug` form can show it.
const LINK: &str = "https://app.example/link/1";

/// An environment with a fake of the binding.
struct FakeBinding {
    env: Env,
    messages: Rc<RefCell<Vec<Json>>>,
    _send: Fake,
}

impl FakeBinding {
    /// Makes a binding. Its function `send` keeps the message, and then it does `answer`.
    fn new(answer: impl Fn() -> Result<JsValue, JsValue> + 'static) -> Check<Self> {
        let messages = Rc::<RefCell<Vec<Json>>>::default();
        let found = Rc::clone(&messages);
        let binding = Object::new();
        let send = Fake::new(&binding, "send", move |message, _| {
            let message = String::from(JSON::stringify(&message)?);
            let message = serde_json::from_str(&message).map_err(|_| "the message is not JSON")?;
            found.borrow_mut().push(message);
            answer()
        })?;
        let env = Object::new();
        set(&env, BINDING, &binding)?;
        Ok(Self {
            env: env.unchecked_into(),
            messages,
            _send: send,
        })
    }

    /// Makes a binding that accepts each message.
    fn accepting() -> Check<Self> {
        Self::new(|| {
            let result = Object::new();
            set(&result, "messageId", &"1".into())?;
            Ok(Promise::resolve(&result).into())
        })
    }

    /// Makes a binding that rejects each message with `error`.
    fn rejecting(error: JsValue) -> Check<Self> {
        Self::new(move || Ok(Promise::reject(&error).into()))
    }

    fn transport(&self, sender: Sender) -> Check<SendEmailTransport> {
        SendEmailTransport::new(&self.env, BINDING, sender).map_err(message)
    }

    /// Sends `email` to `envelope` from the default sender.
    async fn send(
        &self,
        envelope: &Envelope,
        email: &RenderedEmail,
    ) -> Check<Result<(), DeliveryError>> {
        Ok(self.transport(sender()?)?.send(envelope, email).await)
    }

    /// Examines the messages that the binding got.
    fn got(&self, expected: &[Json]) -> Check {
        equal(&self.messages.borrow().as_slice(), &expected)
    }
}

fn sender() -> Check<Sender> {
    Sender::new("auth@app.example").map_err(text)
}

fn envelope() -> Check<Envelope> {
    let messages = one_message_of_each_type();
    let envelope = messages.first().and_then(Envelope::of);
    envelope.ok_or_else(|| "the testkit has no message".to_owned())
}

fn email() -> RenderedEmail {
    RenderedEmail {
        subject: "Verify".to_owned(),
        text: format!("Open {LINK}"),
        html: None,
    }
}

/// Makes a JavaScript error with the property `code`. Its text has the link of the message.
fn coded(code: &str) -> Check<JsValue> {
    let error = Error::new(&format!("no delivery of {LINK}"));
    set(&error, "code", &code.into())?;
    Ok(error.into())
}

pub(crate) async fn adp_19_the_binding_gets_the_sender_the_recipient_the_subject_the_text_and_the_html(
    _: Context,
) -> Check {
    let timers = Timers::new()?;
    let binding = FakeBinding::accepting()?;
    // The name stays one field. Thus it cannot add an address.
    let name = r#"A" <eve@example.com>, "B"#;
    let transport = binding.transport(sender()?.with_name(name).map_err(text)?)?;
    let email = RenderedEmail {
        html: Some("<p>Open the link</p>".to_owned()),
        ..email()
    };
    equal(&transport.send(&envelope()?, &email).await, &Ok(()))?;
    binding.got(&[json!({
        "from": {"name": name, "email": "auth@app.example"},
        "to": RECIPIENT,
        "subject": "Verify",
        "text": format!("Open {LINK}"),
        "html": "<p>Open the link</p>",
    })])?;
    // The end of the send stops the timer of the time limit.
    equal(&(timers.started().len(), timers.stopped()), &(1, 1))
}

pub(crate) async fn adp_19_the_binding_gets_only_the_address_and_the_text_if_there_is_no_name_and_no_html(
    _: Context,
) -> Check {
    let _timers = Timers::new()?;
    let binding = FakeBinding::accepting()?;
    equal(&binding.send(&envelope()?, &email()).await?, &Ok(()))?;
    binding.got(&[json!({
        "from": "auth@app.example",
        "to": RECIPIENT,
        "subject": "Verify",
        "text": format!("Open {LINK}"),
    })])
}

pub(crate) async fn adp_19_each_known_code_of_the_binding_has_the_class_of_adp_18(
    _: Context,
) -> Check {
    let _timers = Timers::new()?;
    for (code, expected) in [
        ("E_RECIPIENT_SUPPRESSED", DeliveryError::Permanent),
        ("RCPT_NOT_ALLOWED", DeliveryError::Permanent),
        ("E_RATE_LIMIT_EXCEEDED", DeliveryError::Temporary),
        ("E_DAILY_LIMIT_EXCEEDED", DeliveryError::Temporary),
        ("E_INTERNAL_SERVER_ERROR", DeliveryError::Temporary),
    ] {
        let binding = FakeBinding::rejecting(coded(code)?)?;
        let result = binding.send(&envelope()?, &email()).await?;
        equal(&(code, result), &(code, Err(expected)))?;
        equal(&binding.messages.borrow().len(), &1)?;
    }
    Ok(())
}

pub(crate) async fn adp_19_an_error_of_the_binding_with_no_known_code_is_temporary(
    _: Context,
) -> Check {
    let _timers = Timers::new()?;
    let temporary = Err(DeliveryError::Temporary);
    for (case, error) in [
        ("an unknown code", coded("E_UNKNOWN")?),
        ("no code", Error::new("no code").into()),
        ("a text", "E_RECIPIENT_SUPPRESSED".into()),
        ("undefined", JsValue::UNDEFINED),
        ("an object", Object::new().into()),
    ] {
        let binding = FakeBinding::rejecting(error)?;
        let result = binding.send(&envelope()?, &email()).await?;
        equal(&(case, result), &(case, temporary))?;
    }
    Ok(())
}

/// A function that throws gives no promise. A binding of a different type has no function `send`,
/// and the call then also throws.
pub(crate) async fn adp_19_a_binding_that_throws_gives_the_class_of_its_error(_: Context) -> Check {
    let _timers = Timers::new()?;
    for (code, expected) in [
        ("E_UNKNOWN", DeliveryError::Temporary),
        ("RCPT_NOT_ALLOWED", DeliveryError::Permanent),
    ] {
        let error = coded(code)?;
        let binding = FakeBinding::new(move || Err(error.clone()))?;
        let result = binding.send(&envelope()?, &email()).await?;
        equal(&(code, result), &(code, Err(expected)))?;
    }
    let binding = FakeBinding::accepting()?;
    set(&binding.env, "OTHER", &Object::new())?;
    let transport = SendEmailTransport::new(&binding.env, "OTHER", sender()?).map_err(message)?;
    let result = transport.send(&envelope()?, &email()).await;
    equal(&result, &Err(DeliveryError::Temporary))
}

/// The transport did not call the binding. Thus the value of the property is not an error of the
/// binding, and its code has no effect.
pub(crate) async fn adp_19_a_binding_with_no_function_send_gives_a_temporary_error(
    _: Context,
) -> Check {
    let _timers = Timers::new()?;
    let binding = FakeBinding::accepting()?;
    for (case, send) in [
        ("absent", None),
        ("an error", Some(coded("RCPT_NOT_ALLOWED")?)),
    ] {
        let other = Object::new();
        if let Some(send) = send {
            set(&other, "send", &send)?;
        }
        set(&binding.env, "OTHER", &other)?;
        let transport = SendEmailTransport::new(&binding.env, "OTHER", sender()?);
        let transport = transport.map_err(message)?;
        let result = transport.send(&envelope()?, &email()).await;
        equal(&(case, result), &(case, Err(DeliveryError::Temporary)))?;
    }
    Ok(())
}

/// Without a promise, the transport does not know the result. An email must not be lost with no error.
pub(crate) async fn adp_19_a_send_that_gives_no_promise_gives_a_temporary_error(
    _: Context,
) -> Check {
    let _timers = Timers::new()?;
    // The text and the property `code` of a value that is not a promise have no effect.
    for (case, value) in [
        ("undefined", JsValue::UNDEFINED),
        ("null", JsValue::NULL),
        ("false", JsValue::FALSE),
        ("a text", "RCPT_NOT_ALLOWED".into()),
        ("an object", coded("RCPT_NOT_ALLOWED")?),
    ] {
        let binding = FakeBinding::new(move || Ok(value.clone()))?;
        let result = binding.send(&envelope()?, &email()).await?;
        equal(&(case, result), &(case, Err(DeliveryError::Temporary)))?;
        equal(&binding.messages.borrow().len(), &1)?;
    }
    Ok(())
}

/// The `worker` crate calls `then` of the value and does not examine its type. The transport accepts
/// the same values.
pub(crate) async fn adp_19_an_object_with_a_function_then_is_a_promise(_: Context) -> Check {
    let _timers = Timers::new()?;
    for (error, expected) in [
        (None, Ok(())),
        (
            Some(coded("RCPT_NOT_ALLOWED")?),
            Err(DeliveryError::Permanent),
        ),
    ] {
        let promise = Object::new();
        let _then = Fake::new(&promise, "then", move |resolve, reject| {
            let (function, value) = match &error {
                None => (resolve, JsValue::UNDEFINED),
                Some(error) => (reject, error.clone()),
            };
            function
                .dyn_into::<Function>()?
                .call1(&JsValue::UNDEFINED, &value)
        })?;
        let binding = FakeBinding::new(move || Ok(promise.clone().into()))?;
        let result = binding.send(&envelope()?, &email()).await?;
        equal(&result, &expected)?;
    }
    Ok(())
}

pub(crate) async fn adp_19_a_send_that_does_not_complete_gives_a_temporary_error_after_10_seconds(
    _: Context,
) -> Check {
    let timers = Timers::new()?;
    let binding = FakeBinding::new(|| Ok(Promise::new(&mut |_, _| {}).into()))?;
    let transport = binding.transport(sender()?)?;
    let (envelope, email) = (envelope()?, email());
    let mut send = transport.send(&envelope, &email);
    equal(&completes(&mut send).await, &false)?;
    equal(&binding.messages.borrow().len(), &1)?;
    equal(&timers.started(), &vec![10_000.0])?;
    timers.end_current()?;
    equal(&send.await, &Err(DeliveryError::Temporary))
}

pub(crate) async fn adp_19_a_dropped_send_stops_the_timer_of_the_time_limit(_: Context) -> Check {
    let timers = Timers::new()?;
    let binding = FakeBinding::new(|| Ok(Promise::new(&mut |_, _| {}).into()))?;
    let transport = binding.transport(sender()?)?;
    let (envelope, email) = (envelope()?, email());
    let mut send = transport.send(&envelope, &email);
    equal(&completes(&mut send).await, &false)?;
    equal(&(timers.started().len(), timers.stopped()), &(1, 0))?;
    drop(send);
    equal(&(timers.started().len(), timers.stopped()), &(1, 1))
}

/// The binding cannot stop a send that started. Thus its promise can complete after the limit.
pub(crate) async fn adp_19_a_promise_that_completes_after_the_limit_has_no_effect(
    _: Context,
) -> Check {
    let timers = Timers::new()?;
    // The hook of the test Worker writes each panic to this function.
    let errors = Rc::new(Cell::new(0));
    let count = Rc::clone(&errors);
    let _console = Fake::new(&property(&global(), "console")?, "error", move |_, _| {
        count.set(count.get() + 1);
        Ok(JsValue::UNDEFINED)
    })?;
    let error = coded("RCPT_NOT_ALLOWED")?;
    for resolves in [true, false] {
        let mut functions = None;
        let promise = Promise::new(&mut |resolve, reject| functions = Some((resolve, reject)));
        let (resolve, reject) = functions.ok_or("the promise has no functions")?;
        let given = promise.clone();
        let binding = FakeBinding::new(move || Ok(given.clone().into()))?;
        let transport = binding.transport(sender()?)?;
        let (envelope, email) = (envelope()?, email());
        let mut send = transport.send(&envelope, &email);
        equal(&completes(&mut send).await, &false)?;
        timers.end_current()?;
        let result = send.await;
        let function = if resolves { resolve } else { reject };
        function
            .call1(&JsValue::UNDEFINED, &error)
            .map_err(text_of)?;
        // The transport waited for the promise first. Thus its functions run before this line ends.
        equal(&JsFuture::from(promise).await.is_ok(), &resolves)?;
        equal(
            &(resolves, result),
            &(resolves, Err(DeliveryError::Temporary)),
        )?;
        equal(&errors.get(), &0)?;
    }
    Ok(())
}

pub(crate) async fn adp_19_an_absent_binding_gives_an_error_when_the_application_makes_the_transport(
    _: Context,
) -> Check {
    let binding = FakeBinding::accepting()?;
    binding.transport(sender()?)?;
    let absent = SendEmailTransport::new(&binding.env, "OTHER", sender()?);
    equal(&absent.is_err(), &true)
}

pub(crate) async fn adp_19_an_address_that_is_not_valid_does_not_go_to_the_binding(
    _: Context,
) -> Check {
    let _timers = Timers::new()?;
    let binding = FakeBinding::accepting()?;
    for address in [
        "",
        "ada",
        "ada@example.com,eve@example.com",
        "Ada <ada@example.com>",
        "ada@example.com\r\nBcc: eve@example.com",
    ] {
        let mut envelope = envelope()?;
        envelope.to = Email::new(address);
        let result = binding.send(&envelope, &email()).await?;
        let expected = Err(DeliveryError::Permanent);
        equal(&(address, result), &(address, expected))?;
    }
    binding.got(&[])
}

/// A subject can have a name from a user. Thus the transport changes it and does not refuse it.
pub(crate) async fn adp_19_a_subject_with_a_line_break_goes_to_the_binding_in_one_line(
    _: Context,
) -> Check {
    let _timers = Timers::new()?;
    let binding = FakeBinding::accepting()?;
    let email = RenderedEmail {
        subject: "Verify\r\nBcc: eve@example.com".to_owned(),
        ..email()
    };
    equal(&binding.send(&envelope()?, &email).await?, &Ok(()))?;
    let messages = binding.messages.borrow();
    let subject = messages.first().and_then(|message| message.get("subject"));
    equal(&subject, &Some(&json!("Verify  Bcc: eve@example.com")))
}

pub(crate) async fn adp_19_the_debug_form_of_the_transport_and_of_an_error_shows_no_message(
    _: Context,
) -> Check {
    let _timers = Timers::new()?;
    let binding = FakeBinding::rejecting(coded("E_RECIPIENT_SUPPRESSED")?)?;
    let transport = binding.transport(sender()?)?;
    let result = transport.send(&envelope()?, &email()).await;
    let shown =
        "SendEmailTransport { sender: Sender { address: \"auth@app.example\", name: None }, .. }";
    equal(&text(&transport), &shown.to_owned())?;
    // The error of the runtime has the link in its text. The error of the transport does not.
    equal(&text(result), &"Err(Permanent)".to_owned())?;
    let absent = SendEmailTransport::new(&binding.env, "OTHER", sender()?);
    let error = absent.err().ok_or("the transport has no binding")?;
    let shown = r#"RustError("Binding `OTHER` is undefined.")"#;
    equal(&text(&error), &shown.to_owned())
}
