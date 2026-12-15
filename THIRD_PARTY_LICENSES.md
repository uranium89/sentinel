# Third-Party Licenses

Sentinel is MIT licensed (see [LICENSE](LICENSE)). This file audits the
third-party components it depends on.

- Generated from `mcp-server/Cargo.lock`.
- Policy enforced by [`mcp-server/deny.toml`](mcp-server/deny.toml) with
  `cargo deny check` (0 errors).
- No GPL/AGPL-only Rust dependency is present. The only copyleft Rust
  dependency is MPL-2.0 (file-level copyleft, used unmodified).
- This is an engineering inventory, not legal advice; have counsel review it
  before GA.

## Wrapped / external tools

| Tool | License | How it is used |
|------|---------|----------------|
| [Nuclei](https://github.com/projectdiscovery/nuclei) | MIT | Optional external binary; invoked with an argv allowlist and curated detection templates |
| [OWASP ZAP](https://github.com/zaproxy/zaproxy) | Apache-2.0 | Optional external binary; passive baseline only |
| Chromium / Google Chrome | BSD-3-Clause (plus third-party notices) | Optional headless browser via `chromiumoxide`; not redistributed |
| [OSV](https://osv.dev) API and advisory data | OSV service (Apache-2.0 tooling); advisory data retains upstream licenses (e.g. GHSA CC-BY-4.0) | Offline cache is embedded; live API is opt-in |

Benchmark-only containers (never distributed): OWASP Juice Shop (MIT) and
DVWA (GPL-3.0). DVWA is used as an isolated local test target over the network,
never linked or redistributed with Sentinel.

## Rust dependency summary

Workspace crates (all MIT): `sentinel-core 0.1.0`, `sentinel-scope 0.1.0`, `sentinel-server 0.1.0`, `sentinel-store 0.1.0`, `sentinel-tools 0.1.0`.

| License expression | Crates |
|---|---:|
| `MIT OR Apache-2.0` | 201 |
| `MIT` | 71 |
| `Apache-2.0 OR MIT` | 20 |
| `Unicode-3.0` | 18 |
| `MIT/Apache-2.0` | 9 |
| `Unlicense OR MIT` | 6 |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 5 |
| `Apache-2.0` | 4 |
| `ISC` | 4 |
| `MPL-2.0` | 4 |
| `Apache-2.0 OR ISC OR MIT` | 3 |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 2 |
| `Apache-2.0/MIT` | 2 |
| `BSD-2-Clause OR Apache-2.0 OR MIT` | 2 |
| `CDLA-Permissive-2.0` | 2 |
| `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | 2 |
| `Unlicense/MIT` | 2 |
| `(Apache-2.0 OR MIT) AND BSD-3-Clause` | 1 |
| `Apache-2.0 / MIT` | 1 |
| `Apache-2.0 AND ISC` | 1 |
| `Apache-2.0 OR BSL-1.0` | 1 |
| `BSD-3-Clause` | 1 |
| `CC0-1.0 OR MIT-0 OR Apache-2.0` | 1 |
| `ISC AND (Apache-2.0 OR ISC)` | 1 |
| `ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)` | 1 |
| `MIT AND BSD-3-Clause` | 1 |
| `MIT OR Apache-2.0 OR Zlib` | 1 |
| `MIT-0` | 1 |
| `Zlib` | 1 |
| `Zlib OR Apache-2.0 OR MIT` | 1 |

Regenerate with:

```bash
cd mcp-server && cargo deny check licenses
```

## Appendix: full Rust dependency inventory

### MIT OR Apache-2.0

`ahash 0.8.17`, `allocator-api2 0.2.22`, `android_system_properties 0.1.7`, `anstream 1.0.1`, `anstyle 1.0.15`, `anstyle-parse 1.0.1`, `anstyle-query 1.1.6`, `anstyle-wincon 3.0.12`, `asn1-rs 0.7.2`, `asn1-rs-derive 0.6.0`, `async-trait 0.1.92`, `base64 0.22.1`, `base64 0.23.1`, `bitflags 2.13.2`, `block-buffer 0.10.4`, `block-buffer 0.12.2`, `bumpalo 3.20.4`, `cc 1.14.0`, `cfg-if 1.0.5`, `chacha20 0.10.2`, `chromiumoxide 0.9.1`, `chromiumoxide_cdp 0.9.1`, `chromiumoxide_pdl 0.9.1`, `chromiumoxide_types 0.9.1`, `chrono 0.4.46`, `clap 4.6.10`, `clap_builder 4.6.10`, `clap_derive 4.6.9`, `clap_lex 1.1.2`, `cmake 0.1.58`, `colorchoice 1.0.6`, `core-foundation 0.10.1`, `core-foundation-sys 0.8.7`, `cpufeatures 0.2.17`, `cpufeatures 0.3.2`, `crypto-common 0.1.7`, `crypto-common 0.2.2`, `der-parser 10.0.0`, `deranged 0.5.9`, `digest 0.10.7`, `digest 0.11.3`, `displaydoc 0.2.7`, `dtoa 1.0.11`, `dyn-clone 1.0.20`, `either 1.19.0`, `email_address 0.2.10`, `errno 0.3.15`, `find-msvc-tools 0.1.18`, `form_urlencoded 1.2.3`, `futures 0.3.34`, `futures-channel 0.3.34`, `futures-core 0.3.34`, `futures-executor 0.3.34`, `futures-io 0.3.34`, `futures-macro 0.3.34`, `futures-sink 0.3.34`, `futures-task 0.3.34`, `futures-util 0.3.34`, `getopts 0.2.24`, `getrandom 0.2.17`, `getrandom 0.3.4`, `getrandom 0.4.4`, `hashbrown 0.17.2`, `heck 0.5.0`, `html5ever 0.40.1`, `http 1.6.0`, `httparse 1.10.1`, `httpdate 1.0.4`, `hybrid-array 0.4.16`, `iana-time-zone 0.1.65`, `iana-time-zone-haiku 0.1.2`, `idna 1.1.0`, `ipnet 2.12.3`, `is_terminal_polyfill 1.70.2`, `itoa 1.0.19`, `jni-sys 0.3.1`, `jni-sys 0.4.1`, `jni-sys-macros 0.4.1`, `jobserver 0.1.35`, `js-sys 0.3.107`, `lazy_static 1.5.1`, `libc 0.2.191`, `lock_api 0.4.14`, `log 0.4.35`, `markup5ever 0.40.0`, `mime 0.3.18`, `num-bigint 0.4.8`, `num-conv 0.2.2`, `num-integer 0.1.47`, `num-traits 0.2.19`, `oid-registry 0.8.1`, `once_cell 1.21.4`, `once_cell_polyfill 1.70.2`, `openssl-probe 0.2.2`, `parking_lot 0.12.5`, `parking_lot_core 0.9.12`, `pastey 0.2.3`, `percent-encoding 2.3.2`, `pkg-config 0.3.34`, `powerfmt 0.2.1`, `ppv-lite86 0.2.21`, `proc-macro2 1.0.107`, `quinn 0.11.12`, `quinn-proto 0.11.19`, `quinn-udp 0.5.16`, `quote 1.0.47`, `rand 0.10.5`, `rand 0.9.5`, `rand_chacha 0.9.0`, `rand_core 0.10.1`, `rand_core 0.9.5`, `rand_pcg 0.10.3`, `ref-cast 1.0.27`, `ref-cast-impl 1.0.27`, `regex 1.13.2`, `regex-automata 0.4.19`, `regex-syntax 0.8.12`, `reqwest 0.13.1`, `rustc_version 0.4.1`, `rustls-pki-types 1.16.0`, `rustls-platform-verifier 0.6.2`, `rustls-platform-verifier-android 0.1.1`, `rustversion 1.0.23`, `scopeguard 1.2.0`, `security-framework 3.7.0`, `security-framework-sys 2.17.0`, `semver 1.0.28`, `serde 1.0.230`, `serde_core 1.0.230`, `serde_derive 1.0.230`, `serde_derive_internals 0.30.0`, `serde_json 1.0.157`, `serde_path_to_error 0.1.20`, `servo_arc 0.5.0`, `sha1 0.10.7`, `sha2 0.10.9`, `sha2 0.11.3`, `shlex 2.0.1`, `signal-hook-registry 1.4.9`, `simdutf8 0.1.5`, `siphasher 1.0.5`, `smallvec 1.16.6`, `socket2 0.6.7`, `sse-stream 0.2.6`, `stable_deref_trait 1.2.1`, `string_cache 0.11.0`, `string_cache_codegen 0.11.2`, `syn 2.0.119`, `syn 3.0.10`, `tempfile 3.27.0`, `tendril 0.5.1`, `thiserror 1.0.69`, `thiserror 2.0.21`, `thiserror-impl 1.0.69`, `thiserror-impl 2.0.21`, `thread_local 1.1.10`, `time 0.3.55`, `time-core 0.1.9`, `time-macros 0.2.32`, `tokio-rustls 0.26.6`, `tungstenite 0.28.0`, `typenum 1.20.1`, `unicode-width 0.2.3`, `url 2.5.9`, `utf-8 0.7.6`, `wasm-bindgen 0.2.130`, `wasm-bindgen-futures 0.4.80`, `wasm-bindgen-macro 0.2.130`, `wasm-bindgen-macro-support 0.2.130`, `wasm-bindgen-shared 0.2.130`, `web-sys 0.3.107`, `web-time 1.1.0`, `web_atoms 0.3.0`, `windows-core 0.62.2`, `windows-implement 0.60.2`, `windows-interface 0.59.3`, `windows-link 0.2.1`, `windows-registry 0.6.1`, `windows-result 0.4.1`, `windows-strings 0.5.1`, `windows-sys 0.45.0`, `windows-sys 0.52.0`, `windows-sys 0.61.2`, `windows-targets 0.42.2`, `windows-targets 0.52.6`, `windows_aarch64_gnullvm 0.42.2`, `windows_aarch64_gnullvm 0.52.6`, `windows_aarch64_msvc 0.42.2`, `windows_aarch64_msvc 0.52.6`, `windows_i686_gnu 0.42.2`, `windows_i686_gnu 0.52.6`, `windows_i686_gnullvm 0.52.6`, `windows_i686_msvc 0.42.2`, `windows_i686_msvc 0.52.6`, `windows_x86_64_gnu 0.42.2`, `windows_x86_64_gnu 0.52.6`, `windows_x86_64_gnullvm 0.42.2`, `windows_x86_64_gnullvm 0.52.6`, `windows_x86_64_msvc 0.42.2`, `windows_x86_64_msvc 0.52.6`, `x509-parser 0.18.1`

### MIT

`async-tungstenite 0.32.1`, `axum 0.8.9`, `axum-core 0.5.6`, `bytes 1.12.2`, `cfg_aliases 0.2.2`, `combine 4.6.10`, `darling 0.24.1`, `darling_core 0.24.1`, `darling_macro 0.24.1`, `data-encoding 2.11.1`, `derive_more 2.1.1`, `derive_more-impl 2.1.1`, `fancy-regex 0.21.0`, `fluent-uri 0.4.1`, `generic-array 0.14.7`, `h2 0.4.21`, `http-body 1.1.0`, `http-body-util 0.1.5`, `hyper 1.13.1`, `hyper-util 0.1.22`, `jsonschema 0.66.1`, `jsonschema-graph 0.66.1`, `jsonschema-regex 0.66.1`, `jsonschema-value 0.66.1`, `matchers 0.2.0`, `micromap 0.3.0`, `mio 1.2.6`, `new_debug_unreachable 1.0.6`, `nom 7.1.3`, `nu-ansi-term 0.50.3`, `outref 0.5.2`, `phf 0.14.0`, `phf_codegen 0.14.0`, `phf_generator 0.14.0`, `phf_macros 0.14.0`, `phf_shared 0.14.0`, `precomputed-hash 0.1.1`, `redox_syscall 0.5.18`, `referencing 0.66.1`, `schannel 0.1.31`, `schemars 1.2.3`, `schemars_derive 1.2.3`, `serde_yaml_ng 0.10.0`, `sharded-slab 0.1.7`, `slab 0.4.12`, `strsim 0.11.1`, `strum 0.28.0`, `strum_macros 0.28.0`, `synstructure 0.13.2`, `synstructure 0.14.0`, `tokio 1.54.2`, `tokio-macros 2.7.2`, `tokio-stream 0.1.19`, `tokio-util 0.7.20`, `tower 0.5.3`, `tower-http 0.6.11`, `tower-layer 0.3.3`, `tower-service 0.3.3`, `tracing 0.1.45`, `tracing-attributes 0.1.32`, `tracing-core 0.1.37`, `tracing-log 0.2.0`, `tracing-subscriber 0.3.24`, `try-lock 0.2.5`, `unsafe-libyaml 0.2.11`, `uuid-simd 0.8.0`, `valuable 0.1.1`, `vsimd 0.8.0`, `want 0.3.2`, `which 8.0.7`, `zmij 1.0.23`

### Apache-2.0 OR MIT

`atomic-waker 1.1.2`, `autocfg 1.5.2`, `bit-set 0.8.0`, `bit-vec 0.8.0`, `const-oid 0.10.3`, `equivalent 1.0.3`, `fastrand 2.5.0`, `idna_adapter 1.2.2`, `indexmap 2.15.0`, `multiversion_no_op 1.0.0`, `pin-project-lite 0.2.19`, `portable-atomic 1.15.0`, `portable-atomic-util 0.2.8`, `rustc-hash 2.1.4`, `utf8_iter 1.1.0`, `utf8parse 0.2.2`, `utf_types 1.0.0`, `uuid 1.29.3`, `zeroize 1.9.2`, `zeroize_derive 1.5.0`

### Unicode-3.0

`icu_collections 2.4.0`, `icu_locale_core 2.4.0`, `icu_normalizer 2.4.0`, `icu_normalizer_data 2.4.0`, `icu_properties 2.4.0`, `icu_properties_data 2.4.0`, `icu_provider 2.4.0`, `litemap 0.8.3`, `potential_utf 0.1.6`, `tinystr 0.8.5`, `writeable 0.6.4`, `yoke 0.8.4`, `yoke-derive 0.8.4`, `zerofrom 0.1.8`, `zerofrom-derive 0.1.8`, `zerotrie 0.2.5`, `zerovec 0.11.9`, `zerovec-derive 0.11.7`

### MIT/Apache-2.0

`asn1-rs-impl 0.2.0`, `core_detect 1.0.0`, `futures-timer 3.0.4`, `ident_case 1.0.1`, `jni 0.21.1`, `minimal-lexical 0.2.1`, `rusticata-macros 4.1.0`, `serde_urlencoded 0.7.1`, `version_check 0.9.5`

### Unlicense OR MIT

`aho-corasick 1.1.5`, `jiff 1.1.1`, `jiff-core 1.1.1`, `jiff-static 1.1.1`, `memchr 2.8.4`, `winapi-util 0.1.11`

### Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT

`linux-raw-sys 0.12.1`, `rustix 1.1.6`, `wasi 0.11.1+wasi-snapshot-preview1`, `wasip2 1.0.4+wasi-0.2.12`, `wit-bindgen 0.57.1`

### Apache-2.0

`rmcp 3.14.0`, `rmcp-macros 3.14.0`, `sync_wrapper 1.0.3`, `unicode-general-category 1.1.0`

### ISC

`ego-tree 0.11.1`, `rustls-webpki 0.103.17`, `scraper 0.29.0`, `untrusted 0.9.0`

### MPL-2.0

`cssparser 0.38.0`, `cssparser-macros 0.7.1`, `dtoa-short 0.3.5`, `selectors 0.41.0`

### Apache-2.0 OR ISC OR MIT

`hyper-rustls 0.27.10`, `rustls 0.23.49`, `rustls-native-certs 0.8.5`

### (MIT OR Apache-2.0) AND Unicode-3.0

`unicode-ident 1.0.27`, `unicode-normalization 0.1.26`

### Apache-2.0/MIT

`bytecount 0.6.9`, `cesu8 1.1.0`

### BSD-2-Clause OR Apache-2.0 OR MIT

`zerocopy 0.8.66`, `zerocopy-derive 0.8.66`

### CDLA-Permissive-2.0

`webpki-root-certs 1.0.12`, `webpki-roots 1.0.12`

### MIT OR Apache-2.0 OR LGPL-2.1-or-later

`r-efi 5.3.0`, `r-efi 7.2.0`

### Unlicense/MIT

`same-file 1.0.6`, `walkdir 2.5.1`

### (Apache-2.0 OR MIT) AND BSD-3-Clause

`encoding_rs 0.8.44`

### Apache-2.0 / MIT

`fnv 1.0.7`

### Apache-2.0 AND ISC

`ring 0.17.14`

### Apache-2.0 OR BSL-1.0

`ryu 1.0.23`

### BSD-3-Clause

`subtle 2.6.1`

### CC0-1.0 OR MIT-0 OR Apache-2.0

`dunce 1.0.5`

### ISC AND (Apache-2.0 OR ISC)

`aws-lc-rs 1.20.0`

### ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)

`aws-lc-sys 0.48.0`

### MIT AND BSD-3-Clause

`matchit 0.8.4`

### MIT OR Apache-2.0 OR Zlib

`lru-slab 0.1.3`

### MIT-0

`borrow-or-share 0.2.4`

### Zlib

`foldhash 0.2.0`

### Zlib OR Apache-2.0 OR MIT

`tinyvec 1.13.3`

