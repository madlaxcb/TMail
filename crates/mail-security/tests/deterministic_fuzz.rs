use mail_security::archive_guard::{ArchiveLimits, inspect_archive_bytes};
use mail_security::openpgp::{armor_decode, detect_legacy_openpgp_packet, parse_public_key_armor};
use mail_security::scanner::parse_mpcmdrun_outcome;
use mail_security::smime::parse_x509_cert_pem;
use mail_security::url_guard::inspect_outbound_link;

fn fuzz_iters() -> usize {
    std::env::var("TMAIL_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(500)
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn mutate(&mut self, seeds: &[&[u8]], max_len: usize) -> Vec<u8> {
        let base = seeds[(self.next() as usize) % seeds.len()];
        let mut buf = base.to_vec();
        let ops = 1 + (self.next() as usize % 6);
        for _ in 0..ops {
            match self.next() % 5 {
                0 if !buf.is_empty() => {
                    let i = (self.next() as usize) % buf.len();
                    buf[i] ^= (self.next() as u8) | 1;
                }
                1 if buf.len() < max_len => {
                    let i = (self.next() as usize) % (buf.len() + 1);
                    buf.insert(i, self.next() as u8);
                }
                2 if buf.len() > 2 => {
                    let i = (self.next() as usize) % buf.len();
                    buf.remove(i);
                }
                3 if buf.len() < max_len => {
                    let slice = seeds[(self.next() as usize) % seeds.len()];
                    let take = slice.len().min(48);
                    buf.extend_from_slice(&slice[..take]);
                }
                _ => {
                    let new_len = (self.next() as usize) % (buf.len().max(1));
                    buf.truncate(new_len);
                }
            }
        }
        buf
    }
}

#[test]
fn deterministic_mutation_fuzz_security_five_surfaces() {
    let iters = fuzz_iters();
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);

    let archive_seeds: &[&[u8]] = &[
        b"PK\x03\x04\x14\x00\x00\x00\x08\x00\x00\x00!\x00../../../../evil.exe",
        b"PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03malformed-gzip",
    ];
    let url_seeds: &[&[u8]] = &[
        b"https://trusted.com@evil.invalid/login\0https://trusted.com",
        b"javascript:alert(1)\0Click here",
        b"https://\xd0\xb0pple.com/verify\0https://apple.com",
        b"mailto:ops@example.com\0Email Support",
    ];
    let mpcmd_seeds: &[&[u8]] = &[
        b"Threat found: Win32/EICAR.test\nSkipping file.",
        b"\xe5\x8f\x91\xe7\x8e\xb0\xe5\xa8\x81\xe8\x83\x81 Trojan:Test!EICAR",
        b"Engine initialization failed: 0x80070005",
    ];
    let pgp_seeds: &[&[u8]] = &[
        b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----",
        b"-----BEGIN PGP MESSAGE-----\n\n\x99\x01\x02legacy-rsa\n=zzzz\n-----END PGP MESSAGE-----",
        b"\x85\x01\x0c\x04\x00\x01legacy-packet",
    ];
    let smime_seeds: &[&[u8]] = &[
        b"-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----",
        b"\x30\x80\x30\x80\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05",
        b"-----BEGIN CERTIFICATE-----\nnot-valid-base64!!!\n-----END CERTIFICATE-----",
    ];

    for _ in 0..iters {
        let d_zip = rng.mutate(archive_seeds, 2048);
        let _ = inspect_archive_bytes(&d_zip, &ArchiveLimits::default());

        let d_url = String::from_utf8_lossy(&rng.mutate(url_seeds, 512)).into_owned();
        let (href, text) = d_url.split_once('\0').unwrap_or((d_url.as_str(), "Link"));
        let _ = inspect_outbound_link(href, text);

        let d_av = String::from_utf8_lossy(&rng.mutate(mpcmd_seeds, 512)).into_owned();
        let _ = parse_mpcmdrun_outcome(Some(2), &d_av, "", true);
        let _ = parse_mpcmdrun_outcome(Some(0), &d_av, "", true);
        let _ = parse_mpcmdrun_outcome(Some(0), &d_av, "", false);

        // Surface 4: OpenPGP Armor / CRC-24 & Legacy Packet detector
        let d_pgp_bytes = rng.mutate(pgp_seeds, 1024);
        let _ = detect_legacy_openpgp_packet(&d_pgp_bytes);
        let d_pgp_str = String::from_utf8_lossy(&d_pgp_bytes).into_owned();
        let _ = armor_decode(&d_pgp_str, None);
        let _ = parse_public_key_armor(&d_pgp_str);

        // Surface 5: S/MIME X.509 PEM / ASN.1 DER parser
        let d_smime = String::from_utf8_lossy(&rng.mutate(smime_seeds, 1024)).into_owned();
        let _ = parse_x509_cert_pem(&d_smime, 1_700_000_000_000);
    }
}
