# Fuzzing

libFuzzer targets for the parts of this repository that read bytes they do not control. They are
built through C with clang (`-fsanitize=fuzzer,address,undefined`; leaks are checked).

| Target | What it feeds | What it checks |
|---|---|---|
| `pem` ([fuzz_pem.nim](fuzz_pem.nim)) | text to the PEM decoder of `bearssl/pem.nim`, in pieces of 1 to 64 bytes or in one | the decoder always makes progress; each object it accepts, encoded again with its banner and decoded again, gives the same banner and the same bytes |
| `secp256r1` ([fuzz_secp256r1.nim](fuzz_secp256r1.nim)) | hash, signature and public key of any length to `secp256r1_i31_vrfy_raw` (this fork's own C code), each in a buffer of exactly its length | the answer is 0 or 1 and the same on a second call; a signature of odd length or a key of the wrong length is refused; it accepts only what BearSSL's own `br_ecdsa_i31_vrfy_raw` accepts too; a signature made with a fixed key verifies, and with one byte changed it does not |

The other files of `bearssl/` hold no parser of their own: they call the C code of
[BearSSL](https://github.com/zystem/BearSSL) (DER, X.509, TLS), which is fuzzed in that project.

## Run

```bash
python3 tools/fuzz.py --seconds 60
```

It needs `clang-18` with the libFuzzer runtime (`libclang-rt-18-dev`) and Nim 2.4.0
(`python3 tools/install_nim.py` installs it, after a SHA-256 check). For each target it builds,
replays `corpus/<target>` and `regression/<target>` once, then fuzzes for the given time. It prints
one line for each run and writes `build/fuzz/junit/fuzz.xml` (JUnit); the exit code is the verdict.
A crash is left in `build/fuzz/artifacts/<target>/`, the grown corpus in `build/fuzz/corpus/<target>/`.

- `corpus/<target>/`: seed inputs, made by `python3 fuzz/make_seeds.py`.
- `regression/<target>/`: inputs that once crashed, kept so that the fault cannot come back.

The workflow [fuzz.yml](../.github/workflows/fuzz.yml) runs it on every pull request and push to
`master` (3 minutes for each target) and every week (2 hours for each target), and keeps the corpus,
crashes, logs and JUnit file as artifacts.

## Status (2026-12-16)

- Run here, on amd64 with clang 18.1.3 and Nim 2.4.0: both targets build; `secp256r1` replayed its
  seeds and fuzzed 10 to 20 seconds without a finding; `pem` fuzzed 15 seconds before the seeds
  existed, without a finding.
- **Known fault in the C code of BearSSL 0.6.1-tls13.4, found by `pem`**: a banner line that ends in
  CRLF keeps its trailing dashes (`TEST-----`), so an object written with `PEM_CRLF` is read back
  with another banner. The seeds `corpus/pem/crlf` and `corpus/pem/line64-flags` show it, and
  `pem-replay` fails on them until the csources move to a BearSSL release that has the fix (merged
  in BearSSL master on 2026-12-14, no release yet).
- Not run: the workflow on GitHub, the 2-hour run, arm64, a differential target against OpenSSL.
