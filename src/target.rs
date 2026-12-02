use std::{net::Ipv6Addr, str::FromStr};

use anyhow::{Context, Result, ensure};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};

const PREFIX: &str = "/.well-known/masque/udp/";

/// A UDP destination for the default RFC 9298 URI template.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Target {
    host: String,
    port: u16,
}

impl Target {
    /// Accepts an ASCII DNS name, IPv4 literal or unbracketed IPv6 literal.
    pub fn new(host: impl Into<String>, port: u16) -> Result<Self> {
        let host = host.into();
        ensure!(port != 0, "target port must be between 1 and 65535");
        let dns_name = host.strip_suffix('.').unwrap_or(&host);
        let valid_name = dns_name.len() <= 253
            && dns_name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
        ensure!(
            valid_name || Ipv6Addr::from_str(&host).is_ok(),
            "invalid target host"
        );
        Ok(Self { host, port })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn path(&self) -> String {
        const ENCODE: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC.remove(b'.').remove(b'-');
        format!(
            "{PREFIX}{}/{}/",
            utf8_percent_encode(&self.host, ENCODE),
            self.port
        )
    }

    pub(crate) fn from_path(path: &str) -> Result<Self> {
        let (host, port) = path
            .strip_prefix(PREFIX)
            .and_then(|p| p.strip_suffix('/'))
            .and_then(|p| p.split_once('/'))
            .context("invalid CONNECT-UDP path")?;
        ensure!(
            !host.contains(':') && !host.contains('/'),
            "invalid target encoding"
        );
        ensure!(
            port.bytes().all(|b| b.is_ascii_digit()),
            "invalid target port"
        );
        Self::new(
            percent_decode_str(host).decode_utf8()?.as_ref(),
            port.parse()?,
        )
    }
}
