# Sample lists

- `pfuzzer587.csv`: 587 samples, in the paper's wall-clock execution order.
- `recent500.csv`: 500 samples, preserving the two source batches in order.

Both CSV files have the columns `set,sha256,category`. Hashes are lowercase
SHA-256 values. The lists contain no sample binaries.

See the root README's **Malware samples** section for access instructions.

These are real malware samples. Handle them only in an isolated environment.

Verify files already placed in the sample tree:

```sh
samples/check_samples.sh --samples /path/to/sample-root
```

Import the supplied ZipCrypto archive (password `infected`) and verify it:

```sh
samples/check_samples.sh --zip /path/to/samples.zip
```

The tool chooses destination folders from each row's `set`. Archive paths
are ignored; only listed hash filenames are accepted. Use `--samples DIR`
to change the destination root, and repeat `--list CSV` to select lists.
Unsupported encryption requires extraction with 7z followed by verification
without `--zip`. Exit codes: 0 complete, 1 missing or bad files, 2 failure.
