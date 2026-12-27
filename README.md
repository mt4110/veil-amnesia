# veil-amnesia

Pure-Rust ephemeral encrypted Linux `/dev/fuse` workspace with deterministic cryptographic key erasure on command exit, timeout, or kill-switch revocation.

## What It Guarantees (and What It Does Not)

- **Ciphertext-only backing store**: Every 4,096-byte plaintext block is encrypted in-process with `XChaCha20-Poly1305` (256-bit OS CSPRNG key, 192-bit unique session prefix + monotonic counter nonce, AAD bound to `VAM1 || session_id || inode || block_idx`).
- **Deterministic key revocation**: The encryption key lives exclusively in the isolated worker process (protected with `mlock`, `RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, and `zeroize`). Upon workload exit, timeout, or kill-switch signal, the key is zeroized before unmounting FUSE and verifying `/proc/self/mountinfo` absence.
- **Explicit operational boundaries**: `veil-amnesia doctor` reports host swap or pipe `core_pattern` blockers honestly. It does not claim full-disk erasure, arbitrary GUI/IDE sandboxing, or network egress blocking (pair with `veil-tell`, `veil-warden`, and `veil-proxy` for full multi-layer isolation).

## Quickstart (Linux)

```bash
mkdir -m 0700 /tmp/amnesia-state
veil-amnesia doctor --state-dir /tmp/amnesia-state
veil-amnesia run \
  --state-dir /tmp/amnesia-state \
  --max-ciphertext-bytes 16777216 \
  --timeout-secs 30 \
  -- /bin/sh -c 'echo synthetic > "$VEIL_AMNESIA_DIR/secret.txt"'
```

## Integration with Veil OS Defense Stack

- **`veil-tell --cow-backing`**: Mount a `veil-amnesia` directory as the Copy-on-Write staging target for Sandlock workspaces so unreviewed agent writes remain ciphertext-only at rest and vanish on abort.
- **`veil-proxy` Kill-Switch Bus**: Connects to `veil-kill-switch-v1` closed-loop revocation to deterministically zeroize keys and unmount active workspaces on policy violation.

## License

MIT — see [LICENSE](LICENSE).
