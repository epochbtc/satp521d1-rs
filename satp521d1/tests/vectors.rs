//! The 33 Schnorr vectors of bip-satp521d1-tapscript.

use satp521d1::{Keypair, PublicKey, SecretKey, Signature};

struct Row {
    index: String,
    sk: Vec<u8>,
    pk: Vec<u8>,
    aux: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
    ok: bool,
    comment: String,
}

fn rows() -> Vec<Row> {
    let text = include_str!("data/satp521d1-schnorr.csv");
    let mut lines = text.lines();
    let header: Vec<&str> = lines.next().unwrap().split(',').collect();
    assert_eq!(
        header,
        [
            "curve",
            "index",
            "secret key",
            "public key",
            "aux_rand",
            "message",
            "signature",
            "verification result",
            "comment"
        ]
    );
    lines
        .filter(|l| !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.splitn(9, ',').collect();
            assert_eq!(f[0], "SATP521D1");
            Row {
                index: f[1].into(),
                sk: hex::decode(f[2]).unwrap(),
                pk: hex::decode(f[3]).unwrap(),
                aux: hex::decode(f[4]).unwrap(),
                msg: hex::decode(f[5]).unwrap(),
                sig: hex::decode(f[6]).unwrap(),
                ok: f[7] == "TRUE",
                comment: f[8].into(),
            }
        })
        .collect()
}

#[test]
fn schnorr_vectors() {
    let rows = rows();
    assert_eq!(rows.len(), 33);
    let (mut valid, mut invalid) = (0, 0);
    for r in rows {
        let ctx = format!("vector {} ({})", r.index, r.comment);
        let result = PublicKey::from_slice(&r.pk)
            .and_then(|pk| Signature::from_slice(&r.sig).map(|s| (pk, s)))
            .and_then(|(pk, sig)| pk.verify(&r.msg, &sig));
        assert_eq!(result.is_ok(), r.ok, "{ctx}");
        if r.ok {
            valid += 1
        } else {
            invalid += 1
        }
        if !r.sk.is_empty() {
            let sk = SecretKey::from_slice(&r.sk).expect(&ctx);
            assert_eq!(
                sk.public_key().to_bytes().as_slice(),
                r.pk.as_slice(),
                "{ctx}"
            );
            let kp = Keypair::from_secret_key(&sk);
            let aux: [u8; 32] = r.aux.as_slice().try_into().expect(&ctx);
            assert_eq!(
                kp.sign_with_aux(&r.msg, &aux).as_bytes().as_slice(),
                r.sig.as_slice(),
                "{ctx}"
            );
        }
    }
    assert!(valid > 0 && invalid > 0);
}
