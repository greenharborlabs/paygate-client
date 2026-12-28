//! Golden Paygate headers and credential: the wire format shared with the server.
use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
use paygate::challenge::{
    ChallengeProtocol, L402WireChallenge, ParsedChallenge, PaymentWireChallenge,
    ProtocolPreference, parse_www_authenticate,
};
use paygate::credentials::build_authorization;
use paygate::invoice::ValidatedBolt11;
use paygate::payers::RawPaymentResult;
use paygate::payers::base::verify_payment_result;
use paygate::serialization::decode_base64_url_nopad;
use serde_json::Value;

const MPP: &str = include_str!("fixtures/paygate/mpp_challenge.json");
const L402: &str = include_str!("fixtures/paygate/l402_challenge.json");
const DUAL: &str = include_str!("fixtures/paygate/dual_challenge.json");
const CREDENTIAL: &str = include_str!("fixtures/paygate/mpp_credential.json");

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn parse(fixture: &Value, preferred: ProtocolPreference) -> ParsedChallenge {
    let headers: Vec<String> = serde_json::from_value(fixture["www_authenticate"].clone()).unwrap();
    parse_www_authenticate(&headers, preferred, true, 0).unwrap()
}

fn payment(challenge: ParsedChallenge) -> PaymentWireChallenge {
    assert_eq!(challenge.protocol(), ChallengeProtocol::Payment);
    let ParsedChallenge::Payment(value) = challenge else {
        unreachable!()
    };
    value
}

fn l402(challenge: ParsedChallenge) -> L402WireChallenge {
    assert_eq!(challenge.protocol(), ChallengeProtocol::L402);
    let ParsedChallenge::L402(value) = challenge else {
        unreachable!()
    };
    value
}

fn decoded(encoded: &str) -> Value {
    serde_json::from_slice(&decode_base64_url_nopad(encoded).unwrap()).unwrap()
}

fn assert_payment(actual: &PaymentWireChallenge, expected: &Value) {
    for key in ["id", "realm", "method", "intent", "digest"] {
        assert_eq!(actual.auth_params[key], expected[key], "{key}");
    }
    assert_eq!(actual.invoice, expected["invoice"]);
    assert_eq!(actual.amount_sats, expected["amount_sats"]);
    assert_eq!(
        actual.payment_hash.as_deref(),
        expected["payment_hash"].as_str()
    );
    assert_eq!(actual.expires, expected["expires"].as_i64());
    assert_eq!(
        actual.description.as_deref(),
        expected["description"].as_str()
    );
    assert_eq!(actual.service.as_deref(), expected["service"].as_str());
    assert_eq!(decoded(&actual.request), expected["request_payload"]);
    assert_eq!(
        decoded(&actual.auth_params["opaque"]),
        expected["opaque_payload"]
    );
}

fn assert_l402(actual: &L402WireChallenge, expected: &Value) {
    assert_eq!(actual.token, expected["token"]);
    assert_eq!(actual.invoice, expected["invoice"]);
    assert_eq!(
        serde_json::to_value(&actual.auth_params).unwrap(),
        expected["auth_params"]
    );
}

#[test]
fn single_protocol_headers_keep_every_field() {
    let fixture = json(MPP);
    let challenge = payment(parse(&fixture, ProtocolPreference::Payment));
    assert_payment(&challenge, &fixture["expected"]);

    let fixture = json(L402);
    let challenge = l402(parse(&fixture, ProtocolPreference::L402));
    assert_l402(&challenge, &fixture["expected"]);
}

#[test]
fn dual_headers_select_the_preferred_protocol_without_losing_fields() {
    let fixture = json(DUAL);
    let expected = &fixture["expected"];
    assert_payment(
        &payment(parse(&fixture, ProtocolPreference::Payment)),
        &expected["payment"],
    );
    assert_l402(
        &l402(parse(&fixture, ProtocolPreference::L402)),
        &expected["l402"],
    );
}

#[test]
fn payment_credential_matches_the_golden_wire_format() {
    let fixture = json(CREDENTIAL);
    let challenge = parse(&json(MPP), ProtocolPreference::Payment);
    let preimage = fixture["preimage"].as_str().unwrap();
    let payment_hash = sha256::Hash::hash(&hex::decode(preimage).unwrap());

    // Credentials can only be built from proof bound to a signed invoice.
    let key = SecretKey::from_slice(&[42_u8; 32]).unwrap();
    let secp = Secp256k1::new();
    let invoice = InvoiceBuilder::new(Currency::Regtest)
        .description("wire fixture".into())
        .payment_hash(payment_hash)
        .payment_secret(PaymentSecret([0; 32]))
        .current_timestamp()
        .min_final_cltv_expiry_delta(144)
        .amount_milli_satoshis(1_250_000)
        .build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &key))
        .unwrap();
    let proof = verify_payment_result(
        &ValidatedBolt11::parse(invoice.to_string()).unwrap(),
        RawPaymentResult {
            amount_sats: 1_250,
            fee_sats: 0,
            payment_hash: Some(payment_hash.to_string()),
            preimage_hex: Some(preimage.to_owned()),
        },
    )
    .unwrap();

    let authorization =
        build_authorization(&challenge, &proof, fixture["source"].as_str()).unwrap();
    let blob = authorization.strip_prefix("Payment ").unwrap();
    assert_eq!(decoded(blob), fixture["expected_decoded"]);
}
