use criterion::{Criterion, criterion_group, criterion_main};
use satp521d1::{Keypair, SecretKey};
use std::hint::black_box;

fn bench(c: &mut Criterion) {
    let sk = SecretKey::from_bytes(&[1; 66]).unwrap();
    let kp = Keypair::from_secret_key(&sk);
    let pk = kp.public_key();
    let msg = [7u8; 32];
    let sig = kp.sign_with_aux(&msg, &[0; 32]);
    c.bench_function("keypair/create", |b| {
        b.iter(|| Keypair::from_secret_key(black_box(&sk)))
    });
    c.bench_function("schnorr/sign", |b| {
        b.iter(|| kp.sign_with_aux(black_box(&msg), &[0; 32]))
    });
    c.bench_function("schnorr/verify", |b| {
        b.iter(|| pk.verify(black_box(&msg), black_box(&sig)).unwrap())
    });
}

criterion_group!(benches, bench);
criterion_main!(benches);
