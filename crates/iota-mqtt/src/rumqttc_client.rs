//! Thin synchronous wrapper around the mature `rumqttc` client.

use std::time::Duration;
use std::{collections::VecDeque, fs};

use rumqttc::{
    Client, Event, Incoming, MqttOptions, QoS, RecvTimeoutError, SubscribeReasonCode, Transport,
};

use crate::{
    IOTA_MQTT_QOS, MqttConfig, MqttConnection, MqttConnectionError, MqttMessage, MqttQos,
    PublishStatus,
};

const MAX_PENDING_MESSAGES: usize = 256;

/// A production MQTT client backed by `rumqttc`.
///
/// `rumqttc` owns MQTT packet encoding, keep-alives, QoS acknowledgements and
/// reconnect state. The adapter contract still validates IoTA topics and
/// payloads after this client returns a message.
pub struct RumqttcConnection {
    username: Option<String>,
    password: Option<String>,
    client: Option<Client>,
    connection: Option<rumqttc::Connection>,
    receive_timeout: Duration,
    connect_timeout: Duration,
    clean_session: bool,
    pending_messages: VecDeque<MqttMessage>,
}

impl std::fmt::Debug for RumqttcConnection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RumqttcConnection")
            .field("username", &self.username.as_ref().map(|_| "<redacted>"))
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("connected", &self.client.is_some())
            .field("receive_timeout", &self.receive_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .finish()
    }
}

impl RumqttcConnection {
    /// Creates a client with optional credentials held only in memory.
    pub fn new(username: Option<String>, password: Option<String>) -> Self {
        Self {
            username,
            password,
            client: None,
            connection: None,
            receive_timeout: Duration::from_millis(50),
            connect_timeout: Duration::from_secs(5),
            clean_session: false,
            pending_messages: VecDeque::new(),
        }
    }

    /// Start without broker-side history when the publisher owns its durable queue.
    #[must_use]
    pub fn with_clean_session(mut self, clean: bool) -> Self {
        self.clean_session = clean;
        self
    }

    /// Replaces the credentials used by the next broker connection.
    ///
    /// The active socket is left untouched. Callers that rotate credentials
    /// must disconnect and reconnect before sending the next operation so the
    /// broker evaluates the new identity.
    pub fn set_credentials(&mut self, username: Option<String>, password: Option<String>) {
        self.username = username;
        self.password = password;
    }

    /// Sets the bounded wait used by [`MqttConnection::receive`].
    #[must_use]
    pub fn with_receive_timeout(mut self, timeout: Duration) -> Self {
        self.receive_timeout = timeout;
        self
    }

    /// Sets the bounded wait used while establishing the MQTT session and
    /// acknowledging subscriptions.
    #[must_use]
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    fn qos(qos: MqttQos) -> QoS {
        match qos {
            MqttQos::AtMostOnce => QoS::AtMostOnce,
            MqttQos::AtLeastOnce => QoS::AtLeastOnce,
            MqttQos::ExactlyOnce => QoS::ExactlyOnce,
        }
    }

    fn map_client_error(error: impl std::fmt::Debug) -> MqttConnectionError {
        MqttConnectionError::Retryable(format!("rumqttc client error: {error:?}"))
    }

    fn map_connection_error(error: rumqttc::ConnectionError) -> MqttConnectionError {
        match error {
            rumqttc::ConnectionError::ConnectionRefused(code) => {
                MqttConnectionError::Permanent(format!("MQTT broker refused connection: {code:?}"))
            }
            other => MqttConnectionError::Retryable(format!("rumqttc connection error: {other:?}")),
        }
    }

    fn next_event(&mut self, deadline: std::time::Instant) -> Result<Event, MqttConnectionError> {
        let connection = self
            .connection
            .as_mut()
            .ok_or_else(|| MqttConnectionError::Retryable("MQTT client is disconnected".into()))?;
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(MqttConnectionError::Retryable(
                "MQTT broker handshake timed out".into(),
            ));
        }
        match connection.recv_timeout(remaining) {
            Err(RecvTimeoutError::Timeout) => Err(MqttConnectionError::Retryable(
                "MQTT broker handshake timed out".into(),
            )),
            Err(RecvTimeoutError::Disconnected) => Err(MqttConnectionError::Retryable(
                "rumqttc connection request channel disconnected".into(),
            )),
            Ok(Err(error)) => Err(Self::map_connection_error(error)),
            Ok(Ok(event)) => Ok(event),
        }
    }

    fn message_from_publish(publish: rumqttc::Publish) -> MqttMessage {
        let qos = match publish.qos {
            QoS::AtMostOnce => MqttQos::AtMostOnce,
            QoS::AtLeastOnce => MqttQos::AtLeastOnce,
            QoS::ExactlyOnce => MqttQos::ExactlyOnce,
        };
        MqttMessage {
            topic: publish.topic,
            payload: publish.payload.to_vec(),
            retained: publish.retain,
            qos,
        }
    }

    fn queue_pending(&mut self, publish: rumqttc::Publish) -> Result<(), MqttConnectionError> {
        if self.pending_messages.len() >= MAX_PENDING_MESSAGES {
            return Err(MqttConnectionError::Retryable(
                "MQTT handshake pending message queue is full".into(),
            ));
        }
        self.pending_messages
            .push_back(Self::message_from_publish(publish));
        Ok(())
    }

    fn wait_for_connack(&mut self) -> Result<(), MqttConnectionError> {
        let deadline = std::time::Instant::now() + self.connect_timeout;
        loop {
            match self.next_event(deadline)? {
                Event::Incoming(Incoming::ConnAck(connack)) => {
                    if connack.code != rumqttc::ConnectReturnCode::Success {
                        return Err(MqttConnectionError::Permanent(format!(
                            "MQTT broker refused connection: {:?}",
                            connack.code
                        )));
                    }
                    return Ok(());
                }
                Event::Incoming(Incoming::Publish(publish)) => {
                    self.queue_pending(publish)?;
                }
                _ => {}
            }
        }
    }

    fn wait_for_suback(&mut self) -> Result<(), MqttConnectionError> {
        let deadline = std::time::Instant::now() + self.connect_timeout;
        loop {
            match self.next_event(deadline)? {
                Event::Incoming(Incoming::SubAck(suback)) => {
                    if suback.return_codes.len() != 1
                        || !matches!(
                            suback.return_codes.first(),
                            Some(SubscribeReasonCode::Success(QoS::AtLeastOnce))
                        )
                    {
                        return Err(MqttConnectionError::Permanent(
                            "MQTT broker did not grant QoS 1 subscription".into(),
                        ));
                    }
                    return Ok(());
                }
                Event::Incoming(Incoming::Publish(publish)) => {
                    self.queue_pending(publish)?;
                }
                _ => {}
            }
        }
    }
}

impl Default for RumqttcConnection {
    fn default() -> Self {
        Self::new(None, None)
    }
}

impl MqttConnection for RumqttcConnection {
    fn connect(&mut self, config: &MqttConfig) -> Result<(), MqttConnectionError> {
        config
            .validate_connection_requirements()
            .map_err(|error| MqttConnectionError::Permanent(error.to_string()))?;
        // `rumqttc::MqttOptions::parse_url` requires a client_id query
        // parameter. IoTA keeps client identity as a validated configuration
        // field, so append it at the third-party boundary and then set it
        // explicitly as well. The identifier grammar makes this append safe.
        let separator = if config.broker_url().contains('?') {
            '&'
        } else {
            '?'
        };
        let broker_url = format!(
            "{}{separator}client_id={}",
            config.broker_url(),
            config.client_id()
        );
        let mut options = MqttOptions::parse_url(broker_url).map_err(|error| {
            MqttConnectionError::Permanent(format!("invalid MQTT URL: {error:?}"))
        })?;
        options.set_client_id(config.client_id().to_owned());
        options.set_clean_session(self.clean_session);
        options.set_keep_alive(Duration::from_secs(30));
        if config.broker_url().starts_with("mqtts://") {
            let ca_path = config.tls_ca_path().ok_or_else(|| {
                MqttConnectionError::Permanent(
                    "mqtts:// requires an explicit CA certificate path".into(),
                )
            })?;
            let ca = fs::read(ca_path).map_err(|error| {
                MqttConnectionError::Permanent(format!("could not read MQTT TLS CA: {error}"))
            })?;
            let client_auth = match (config.tls_client_cert_path(), config.tls_client_key_path()) {
                (Some(cert_path), Some(key_path)) => Some((
                    fs::read(cert_path).map_err(|error| {
                        MqttConnectionError::Permanent(format!(
                            "could not read MQTT TLS client certificate: {error}"
                        ))
                    })?,
                    fs::read(key_path).map_err(|error| {
                        MqttConnectionError::Permanent(format!(
                            "could not read MQTT TLS client key: {error}"
                        ))
                    })?,
                )),
                (None, None) => None,
                _ => {
                    return Err(MqttConnectionError::Permanent(
                        "MQTT TLS client certificate and key must be configured together".into(),
                    ));
                }
            };
            options.set_transport(Transport::tls(ca, client_auth, None));
        }
        if let (Some(username), Some(password)) = (&self.username, &self.password) {
            options.set_credentials(username, password);
        }
        let (client, connection) = Client::new(options, 32);
        self.client = Some(client);
        self.connection = Some(connection);
        self.pending_messages.clear();
        if let Err(error) = self.wait_for_connack() {
            self.client = None;
            self.connection = None;
            return Err(error);
        }
        Ok(())
    }

    fn subscribe(&mut self, topic_filter: &str, qos: MqttQos) -> Result<(), MqttConnectionError> {
        if qos != IOTA_MQTT_QOS {
            return Err(MqttConnectionError::Permanent(
                "IoTA MQTT requires QoS 1 subscriptions".into(),
            ));
        }
        let client = self
            .client
            .as_ref()
            .ok_or_else(|| MqttConnectionError::Retryable("MQTT client is disconnected".into()))?;
        client
            .subscribe(topic_filter, Self::qos(qos))
            .map_err(Self::map_client_error)?;
        self.wait_for_suback()
    }

    fn receive(&mut self) -> Result<Option<MqttMessage>, MqttConnectionError> {
        if let Some(message) = self.pending_messages.pop_front() {
            return Ok(Some(message));
        }
        let connection = self
            .connection
            .as_mut()
            .ok_or_else(|| MqttConnectionError::Retryable("MQTT client is disconnected".into()))?;
        loop {
            match connection.recv_timeout(self.receive_timeout) {
                Err(RecvTimeoutError::Timeout) => return Ok(None),
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(MqttConnectionError::Retryable(
                        "rumqttc connection request channel disconnected".into(),
                    ));
                }
                Ok(Err(error)) => return Err(Self::map_connection_error(error)),
                Ok(Ok(Event::Incoming(Incoming::Publish(publish)))) => {
                    return Ok(Some(Self::message_from_publish(publish)));
                }
                Ok(Ok(_)) => continue,
            }
        }
    }

    fn publish(
        &mut self,
        topic: &str,
        payload: &[u8],
        qos: MqttQos,
    ) -> Result<PublishStatus, MqttConnectionError> {
        if qos != IOTA_MQTT_QOS {
            return Err(MqttConnectionError::Permanent(
                "IoTA MQTT requires QoS 1 publishes".into(),
            ));
        }
        let client = self
            .client
            .as_ref()
            .ok_or_else(|| MqttConnectionError::Retryable("MQTT client is disconnected".into()))?;
        client
            .publish(topic, Self::qos(qos), false, payload.to_vec())
            .map(|()| PublishStatus::Accepted)
            .map_err(Self::map_client_error)
    }

    fn disconnect(&mut self) -> Result<(), MqttConnectionError> {
        if let Some(client) = self.client.take() {
            client.disconnect().map_err(Self::map_client_error)?;
        }
        self.connection = None;
        Ok(())
    }
}
