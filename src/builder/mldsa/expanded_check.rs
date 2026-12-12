//! Exact consistency checks for FIPS 204 expanded signing keys without a seed.

use ml_dsa::{ExpandedSigningKeyBytes, MlDsaParams, VerifyingKey};
use module_lattice::{Elem, Field};
use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

const Q: u32 = 8_380_417;
const N: usize = 256;
const D: u32 = 13;

pub(super) fn is_consistent<P: MlDsaParams>(
    expanded: &ExpandedSigningKeyBytes<P>,
    public: &VerifyingKey<P>,
) -> bool {
    let pk_bytes = public.encode();
    let (rho, _, tr, s1, s2, t0) = P::split_sk(expanded);
    let mut expected_tr = [0; 64];
    Shake256::default()
        .chain(&pk_bytes)
        .finalize_xof()
        .read(&mut expected_tr);
    let mut valid = tr.as_slice().ct_eq(&expected_tr);

    // The backend recomputes t1 but discards the corresponding t0. Check
    // NTT((t1 << d) + t0 - s2) = A_hat * NTT(s1) instead of adding an
    // inverse NTT. For the derived t1, the allowed t0 range is narrower
    // than q, so equality mod q determines each low coefficient exactly.
    let (_, t1) = P::split_vk(&pk_bytes);
    let t1 = P::decode_t1(t1);
    let s2 = Zeroizing::new(P::decode_s2(s2));
    let mut lhs = Zeroizing::new(P::decode_t0(t0));
    let mut s1_hat = Zeroizing::new(P::decode_s1(s1));
    for poly in &mut s1_hat.0 {
        ntt(poly.0.as_mut());
    }
    for (row, ((lhs, high), error)) in lhs.0.iter_mut().zip(&t1.0).zip(&s2.0).enumerate() {
        for ((low, high), error) in lhs.0.iter_mut().zip(&high.0).zip(&error.0) {
            *low = Elem::new(high.0 << D) + *low - *error;
        }
        ntt(lhs.0.as_mut());

        let mut rhs = Zeroizing::new([Elem::default(); N]);
        for (col, s1) in s1_hat.0.iter().enumerate() {
            accumulate_row(&mut rhs, s1.0.as_ref(), rho, row, col);
        }
        for (left, right) in lhs.0.iter().zip(rhs.iter()) {
            valid &= left.0.ct_eq(&right.0);
        }
    }
    bool::from(valid)
}

// FIPS 204 Algorithm 30. Only the public matrix seed and public indices
// affect rejection sampling. SHAKE128's rate is a multiple of three.
fn accumulate_row<F: Field<Int = u32>>(
    rhs: &mut [Elem<F>; N],
    secret: &[Elem<F>; N],
    rho: &[u8],
    row: usize,
    col: usize,
) {
    let mut xof = Shake128::default()
        .chain(rho)
        .chain([col.to_le_bytes()[0], row.to_le_bytes()[0]])
        .finalize_xof();
    let mut block = [0; 168];
    let mut coefficients = rhs.iter_mut().zip(secret);
    loop {
        xof.read(&mut block);
        for &[a, b, c] in block.as_chunks::<3>().0 {
            let sample = u32::from_le_bytes([a, b, c & 0x7f, 0]);
            if sample < Q {
                let Some((sum, secret)) = coefficients.next() else {
                    return;
                };
                *sum = *sum + Elem::new(sample) * *secret;
            }
        }
    }
}

// FIPS 204 Algorithm 41. The backend field type supplies modular arithmetic;
// the butterfly schedule and its twiddle factors depend only on public indices.
fn ntt<F: Field<Int = u32>>(poly: &mut [Elem<F>; N]) {
    let mut k = 0;
    for level in (0..8).rev() {
        let len = 1 << level;
        for chunk in poly.chunks_exact_mut(2 * len) {
            k += 1;
            let zeta = Elem::new(ZETAS[k]);
            let (left, right) = chunk.split_at_mut(len);
            for (left, right) in left.iter_mut().zip(right) {
                let product = zeta * *right;
                *right = *left - product;
                *left = *left + product;
            }
        }
    }
}

// Appendix B: zeta^BitRev8(i) mod q, with zeta = 1753.
#[expect(
    clippy::cast_possible_truncation,
    reason = "table index < 256 and power < q"
)]
const ZETAS: [u32; N] = {
    let mut table = [0; N];
    let mut i = 0;
    let mut power = 1_u64;
    while i < N {
        table[(i as u8).reverse_bits() as usize] = power as u32;
        power = (power * 1753) % (Q as u64);
        i += 1;
    }
    table
};
