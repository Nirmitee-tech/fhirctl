# Encrypted temporary storage

The encrypted temp store holds records on disk for a while without ever writing them in readable form.

## Where it is used

No command uses it today. `copy` now streams records straight from one server to the other and writes nothing to disk, so it has no need for temporary files. The store is held for M4, where bulk `$export` downloads will need to be staged on disk before they are loaded. Until then it is a tested library only.

## How it works

Each run makes a new private folder and a new random key. The key exists only in the program's memory and is never written anywhere. Records are written in blocks of about 64 KB, and each block is encrypted with AES-256-GCM, a standard method that both hides the contents and detects any change. When the run ends, fhirctl wipes the key and deletes the folder.

Records are read back one at a time, so memory use stays the same whether a file holds a hundred records or a hundred million. The test writes and reads 100,000 patient records (about 22 MB) and checks memory grows by less than 4 MB. On the run recorded with this change (28 Nov 2026, Apple silicon laptop) it grew by about 0.15 MB.

## What is protected

- **Readable data on disk.** The test plants names, a social security number, a record number, a birth date and an email address in every record, then searches the raw file for each of them. None is found.
- **Changes to the file.** Changing any byte, swapping two blocks, dropping a block, adding blocks or bytes at the end, cutting the file short, or moving a block or a whole file from one name to another are all detected, and reading stops with an error.
- **A different key.** A file cannot be read with any other key, including one that differs by a single bit.
- **A crash.** If fhirctl is killed before it cleans up, the files stay behind but nobody can read them, because the key died with the program.

## What is not protected

- **Sizes.** Someone who can see the files can tell roughly how much data there is and how many blocks.
- **Memory.** While the run is going, the key and the records being worked on are in memory. Anyone who can read the program's memory, a crash dump or swap space can read them. Wiping the key zeroes the copy fhirctl holds; the AES library keeps its own internal copy that Go gives no way to wipe, which is released to the garbage collector.
- **Leftover files after a crash.** They are unreadable, but they take disk space until the temp folder is cleaned.

## For whoever builds this

- Package: `internal/securetmp`. `New(parent)`, `Store.Create(name)` returns a `Writer` (`Write(record)`, `Close()`), `Store.Open(name)` returns a `Reader` (`Next()` returns `io.EOF` at the end), `Store.Close()`.
- File format: 8-byte magic, 16-byte random file ID, then chunks of `[4-byte length][12-byte nonce][ciphertext]`. The additional data of each chunk is magic, file ID, file name, chunk index (8 bytes) and a last-chunk flag. A file without a last-chunk flag, or with bytes after it, is refused.
- Failures wrap `securetmp.ErrCorrupt`. Use after close returns `securetmp.ErrClosed`.
- Tests: `internal/securetmp/securetmp_test.go`. `TestRoundTripMemoryFlat` does not run in parallel on purpose, because other tests would disturb the memory reading. Benchmark: `go test -run=^$ -bench=. ./internal/securetmp`.
