use h264_dec::tables::*;

fn kraft(codes: &[(u32, u32)]) -> f64 {
    codes.iter().map(|&(_, l)| 0.5f64.powi(l as i32)).sum()
}
fn prefix_free(codes: &[(u32, u32)]) {
    for (i, &(a, la)) in codes.iter().enumerate() {
        for (j, &(b, lb)) in codes.iter().enumerate() {
            if i != j && la <= lb {
                assert!(b >> (lb - la) != a, "code {a:b}/{la} is a prefix of {b:b}/{lb}");
            }
        }
    }
}

#[test]
fn coeff_token_tables_are_prefix_codes() {
    for t in 0..3 {
        let codes: Vec<(u32, u32)> = (0..68).filter(|&i| CT_LEN[t][i] != 0).map(|i| (CT_BITS[t][i] as u32, CT_LEN[t][i] as u32)).collect();
        assert_eq!(codes.len(), 62, "table {t}: 1 + 2 + 3*... = 62 (tc,t1) combinations");
        prefix_free(&codes);
        let k = kraft(&codes);
        println!("coeff_token table {t}: {} codes, Kraft sum {k:.6}", codes.len());
        assert!(k <= 1.0 && k > 0.98);
    }
    let codes: Vec<(u32, u32)> = (0..20).filter(|&i| CDC_CT_LEN[i] != 0).map(|i| (CDC_CT_BITS[i] as u32, CDC_CT_LEN[i] as u32)).collect();
    assert_eq!(codes.len(), 14);
    prefix_free(&codes);
    println!("chroma dc coeff_token Kraft {:.6}", kraft(&codes));
    assert!(kraft(&codes) <= 1.0);
}

#[test]
fn valid_combinations_only() {
    for t in 0..3 {
        for tc in 0..=16usize {
            for t1 in 0..4usize {
                let valid = t1 <= tc.min(3);
                assert_eq!(CT_LEN[t][tc * 4 + t1] != 0, valid, "table {t} tc {tc} t1 {t1}");
            }
        }
    }
}

#[test]
fn total_zeros_and_run_before_are_complete_prefix_codes() {
    for tc in 1..=15usize {
        let n = 17 - tc; // total_zeros 0..=16-tc
        let codes: Vec<(u32, u32)> = (0..n).map(|i| (TZ_BITS[tc - 1][i] as u32, TZ_LEN[tc - 1][i] as u32)).collect();
        assert!(codes.iter().all(|c| c.1 > 0), "tzVlcIndex {tc}");
        prefix_free(&codes);
        // tzVlcIndex 1 leaves the all-zero 9-bit code unused (spec), all others are complete
        let want = if tc == 1 { 1.0 - 1.0 / 512.0 } else { 1.0 };
        assert!((kraft(&codes) - want).abs() < 1e-12, "tzVlcIndex {tc}: Kraft {}", kraft(&codes));
    }
    for tc in 1..=3usize {
        let n = 5 - tc;
        let codes: Vec<(u32, u32)> = (0..n).map(|i| (CDC_TZ_BITS[tc - 1][i] as u32, CDC_TZ_LEN[tc - 1][i] as u32)).collect();
        prefix_free(&codes);
        assert!((kraft(&codes) - 1.0).abs() < 1e-12, "chroma tz {tc}");
    }
    for zl in 1..=7usize {
        let n = if zl < 7 { zl + 1 } else { 15 };
        let codes: Vec<(u32, u32)> = (0..n).map(|i| (RUN_BITS[zl - 1][i] as u32, RUN_LEN[zl - 1][i] as u32)).collect();
        prefix_free(&codes);
        let want = if zl == 7 { 1.0 - 1.0 / 2048.0 } else { 1.0 };
        assert!((kraft(&codes) - want).abs() < 1e-12, "run_before zl {zl}");
    }
}

#[test]
fn ct_lut_equals_linear_search_exhaustive() {
    for t in 0..3 {
        for p in 0..65536u32 {
            // linear search
            let mut want = 0u16;
            for i in 0..68 {
                let l = CT_LEN[t][i] as u32;
                if l != 0 && (p >> (16 - l)) == CT_BITS[t][i] as u32 {
                    want = ((l as u16) << 8) | i as u16;
                    break;
                }
            }
            let lz = (p as u16).leading_zeros();
            let got = if lz >= 16 { 0 } else { CT_LUT[t][lz as usize][(((p << (lz + 1)) & 0xFFFF) >> 12) as usize] };
            assert_eq!(got, want, "table {t} peek {p:016b}");
        }
    }
}

#[test]
fn small_tables_are_permutations() {
    let mut s = [false; 48];
    for &c in CBP_INTRA.iter() {
        s[c as usize] = true;
    }
    assert!(s.iter().all(|&x| x));
    let mut s = [false; 48];
    for &c in CBP_INTER.iter() {
        s[c as usize] = true;
    }
    assert!(s.iter().all(|&x| x));
    let mut z = [false; 16];
    for &c in ZIGZAG4.iter() {
        z[c as usize] = true;
    }
    assert!(z.iter().all(|&x| x));
    for i in 0..16 {
        assert_eq!(BLK_IDX[(BLK_Y[i] * 4 + BLK_X[i]) as usize] as usize, i);
    }
    // alpha/beta/qpc monotone
    for i in 1..52 {
        assert!(ALPHA[i] >= ALPHA[i - 1] && BETA[i] >= BETA[i - 1] && QPC[i] >= QPC[i - 1] && QPC[i] - QPC[i - 1] <= 1);
        for k in 0..3 {
            assert!(TC0[i][k] >= TC0[i - 1][k]);
        }
        for k in 1..3 {
            assert!(TC0[i][k] >= TC0[i][k - 1]);
        }
    }
    assert_eq!(QPC[51], 39);
    assert_eq!(ALPHA[51], 255);
    assert_eq!(BETA[51], 18);
    assert_eq!(TC0[51], [13, 17, 25]);
}
