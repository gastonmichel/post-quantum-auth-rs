//! The email transport for the `send_email` binding (ADP-19).

use core::fmt;
use core::time::Duration;

use pqauth_core::mail::DeliveryError;
use pqauth_core::ports::BoxFuture;
use pqauth_mail::connector::{Sender, http_error, recipient, single_line};
use pqauth_mail::{EmailTransport, Envelope, RenderedEmail};
use worker::js_sys::{Function, Promise, Reflect};
use worker::wasm_bindgen::{JsCast, JsValue};
use worker::wasm_bindgen_futures::JsFuture;
use worker::{EmailAddress, Env, Error, SendEmail, SendEmailBuilder};

use crate::client::limited;

/// The maximum time that the transport waits for the binding (ADP-19).
const TIME_LIMIT: Duration = Duration::from_secs(10);

/// Sends each email through a `send_email` binding of the Worker (ADP-19).
///
/// The Worker holds no API token. Join the transport with a renderer in a
/// `pqauth_mail::EmailMailer`.
///
/// - The transport waits a maximum of 10 seconds for the binding. Then it gives
///   [`DeliveryError::Temporary`]. The binding cannot stop a send that started. Thus the send can
///   complete after the limit, and a retry can then send a second email.
/// - An error of the binding with no known code is temporary, because the transport does not know
///   the result. A retry then can also send a second email.
/// - One email has exactly one recipient.
///
/// The transport writes nothing to a log. Its `Debug` form shows only the sender.
pub struct SendEmailTransport {
    binding: SendEmail,
    sender: Sender,
}

impl SendEmailTransport {
    /// Makes a transport with the binding that has the name `binding` in the configuration of the
    /// Worker.
    ///
    /// # Errors
    ///
    /// Returns the error of the `worker` crate if `env` has no binding with this name. The function
    /// does not examine the type of the binding. Make sure that `binding` is the name of a
    /// `send_email` binding.
    pub fn new(env: &Env, binding: &str, sender: Sender) -> worker::Result<Self> {
        Ok(Self {
            binding: env.send_email(binding)?,
            sender,
        })
    }

    /// Makes the message of the binding for one email.
    fn message(
        &self,
        envelope: &Envelope,
        email: &RenderedEmail,
    ) -> Result<SendEmailBuilder, DeliveryError> {
        let address = self.sender.address();
        let to = recipient(envelope)?;
        let subject = single_line(&email.subject);
        let message = match self.sender.name() {
            Some(name) => {
                let from = EmailAddress::new(name, address);
                SendEmailBuilder::new_with_email_address_and_str(&from, to, &subject)
            }
            None => SendEmailBuilder::new(address, to, &subject),
        };
        message.set_text(&email.text);
        if let Some(html) = &email.html {
            message.set_html(html);
        }
        Ok(message)
    }
}

impl fmt::Debug for SendEmailTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendEmailTransport")
            .field("sender", &self.sender)
            .finish_non_exhaustive()
    }
}

impl EmailTransport for SendEmailTransport {
    fn send<'a>(
        &'a self,
        envelope: &'a Envelope,
        email: &'a RenderedEmail,
    ) -> BoxFuture<'a, Result<(), DeliveryError>> {
        Box::pin(async move {
            let message = self.message(envelope, email)?;
            let send = async { Ok(call(&self.binding, &message).await) };
            let result = limited(send, TIME_LIMIT).await.map_err(http_error)?;
            result.map_err(|error| delivery_error(&error.into()))
        })
    }
}

/// Calls the function `send` of the binding, and waits for its promise.
///
/// `SendEmail::send_with_builder` makes the same call. But it does not catch an error that the
/// function throws before it gives a promise. Such an error stops the request.
///
/// The `worker` crate calls `then` of the value and does not examine its type. Thus an object with a
/// function `then` is also a promise here. Without that function, the result is not known, and the
/// error has no code.
async fn call(binding: &SendEmail, message: &SendEmailBuilder) -> Result<(), JsValue> {
    // Without the function, no call occurs. Thus the property gives no code.
    let function = Reflect::get(binding, &"send".into()).and_then(JsCast::dyn_into::<Function>);
    let function = function.map_err(|_| JsValue::UNDEFINED)?;
    let promise = function.call1(binding, message)?;
    if !Reflect::get(&promise, &"then".into())?.is_function() {
        return Err(JsValue::UNDEFINED);
    }
    JsFuture::from(Promise::resolve(&promise)).await.map(drop)
}

/// Gives the class of an error of the binding (ADP-18, ADP-19).
fn delivery_error(error: &Error) -> DeliveryError {
    match error {
        Error::EmailRecipientSuppressed(_) | Error::EmailRecipientNotAllowed(_) => {
            DeliveryError::Permanent
        }
        _ => DeliveryError::Temporary,
    }
}
