//! The ETH price the relayer posts as the `litoshis_per_eth` fee input.

use std::future::Future;

use anyhow::{Context, ensure};
use serde::Deserialize;

use crate::http::{Http, Request, host, success};

const LITOSHIS_PER_LTC: u64 = 100_000_000;

pub trait Prices {
    /// Litoshis one ETH buys.
    fn litoshis_per_eth(&self) -> impl Future<Output = anyhow::Result<u64>>;
}

/// Coinbase's public exchange rates, `GET /v2/exchange-rates?currency=ETH`, which need no key
/// and quote LTC per ETH directly.
pub struct Coinbase<H> {
    http: H,
    base: String,
}

impl<H: Http> Coinbase<H> {
    /// `base` is the API origin, such as `https://api.coinbase.com`.
    pub fn new(http: H, base: impl Into<String>) -> Self {
        let base = base.into().trim_end_matches('/').to_string();
        Self { http, base }
    }
}

#[derive(Deserialize)]
struct RatesJson {
    data: RatesData,
}

#[derive(Deserialize)]
struct RatesData {
    currency: String,
    rates: Rates,
}

#[derive(Deserialize)]
struct Rates {
    #[serde(rename = "LTC")]
    ltc: String,
}

impl<H: Http> Prices for Coinbase<H> {
    async fn litoshis_per_eth(&self) -> anyhow::Result<u64> {
        let url = format!("{}/v2/exchange-rates?currency=ETH", self.base);
        let response = self
            .http
            .send(Request::get(&url))
            .await
            .with_context(|| format!("GET {}", host(&url)))?;
        let body = success(response, &format!("GET {}", host(&url)))?;
        let rates: RatesJson = serde_json::from_slice(&body).context("exchange rates")?;
        ensure!(
            rates.data.currency == "ETH",
            "exchange rates are for {}, not ETH",
            rates.data.currency
        );
        litoshis(&rates.data.rates.ltc)
    }
}

/// A decimal LTC amount in litoshis, rounded up so the canister never underprices gas.
fn litoshis(ltc: &str) -> anyhow::Result<u64> {
    let (whole, fraction) = ltc.split_once('.').unwrap_or((ltc, ""));
    ensure!(
        !whole.is_empty()
            && whole.bytes().all(|b| b.is_ascii_digit())
            && fraction.bytes().all(|b| b.is_ascii_digit()),
        "{ltc:?} is not a decimal LTC amount"
    );
    let (kept, rest) = fraction.split_at(fraction.len().min(8));
    let value = whole
        .parse::<u64>()
        .ok()
        .and_then(|whole| whole.checked_mul(LITOSHIS_PER_LTC))
        .and_then(|value| value.checked_add(format!("{kept:0<8}").parse().ok()?))
        .and_then(|value| value.checked_add(rest.bytes().any(|b| b != b'0').into()))
        .with_context(|| format!("{ltc} LTC overflows"))?;
    ensure!(value > 0, "an ETH price of {ltc} LTC");
    Ok(value)
}

#[cfg(test)]
mod tests {
    use futures::executor::block_on;

    use super::*;
    use crate::{
        fake_http::{FakeHttp, get_routes},
        http::HttpError,
    };
    const RATES_URL: &str = "https://api.coinbase.com/v2/exchange-rates?currency=ETH";

    fn rates(currency: &str, ltc: &str) -> Vec<u8> {
        format!(
            r#"{{"data":{{"currency":"{currency}","rates":{{"AED":"11051.5734","BTC":"0.0318200","LTC":"{ltc}","USD":"3009.21"}}}}}}"#
        )
        .into_bytes()
    }

    #[test]
    fn coinbase_quotes_litoshis_per_eth_rounded_up() {
        for (ltc, expected) in [
            ("36.8158163265306122", 3_681_581_633),
            ("36.81581632", 3_681_581_632),
            ("36.815816320000", 3_681_581_632),
            ("40", 4_000_000_000),
            ("0.00000001", 1),
        ] {
            let http = get_routes(vec![(RATES_URL.to_string(), 200, rates("ETH", ltc))]);
            let prices = Coinbase::new(&http, "https://api.coinbase.com/");
            assert_eq!(
                block_on(prices.litoshis_per_eth()).unwrap(),
                expected,
                "{ltc}"
            );
        }
    }

    #[test]
    fn coinbase_refuses_bad_quotes() {
        for (status, body) in [
            (200, rates("USD", "36.8")),
            (200, rates("ETH", "0")),
            (200, rates("ETH", "-36.8")),
            (200, rates("ETH", "3.68e1")),
            (200, rates("ETH", "")),
            (200, rates("ETH", "999999999999.5")),
            (429, b"rate limited".to_vec()),
        ] {
            let http = get_routes(vec![(RATES_URL.to_string(), status, body.clone())]);
            let prices = Coinbase::new(&http, "https://api.coinbase.com");
            assert!(
                block_on(prices.litoshis_per_eth()).is_err(),
                "{}",
                String::from_utf8_lossy(&body)
            );
        }
        let http = FakeHttp::new(|_: &Request| Err(HttpError("timeout".to_string())));
        let prices = Coinbase::new(&http, "https://api.coinbase.com");
        assert!(block_on(prices.litoshis_per_eth()).is_err());
    }

    #[test]
    fn transport_errors_name_the_host_not_the_url() {
        let http = FakeHttp::new(|_: &Request| Err(HttpError("timeout".to_string())));
        let prices = Coinbase::new(&http, "https://api.coinbase.com/secret-key");
        let err = format!("{:#}", block_on(prices.litoshis_per_eth()).unwrap_err());
        assert!(err.contains("api.coinbase.com"), "{err}");
        assert!(!err.contains("secret-key"), "{err}");
        assert!(!err.contains("currency=ETH"), "{err}");
    }
}
