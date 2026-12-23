# Ghoti.io Archive

Read and write archive files from C: tar, ZIP and 7z, and compressed tar files
such as `.tar.gz`. List what is inside, unpack it into a directory, or build an
archive of your own.

It is written in C17, works from C++, and is part of the
[Ghoti.io suite](https://github.com/Ghoti-io/suite). It also reads and writes
the older `ar` and `cpio` formats, and can write a `shar`.

**Contents:** [A first look](#a-first-look) · [Get it](#get-it) · [What it can open](#what-it-can-open) · [What's in the box](#whats-in-the-box) · [More examples](#more-examples) · [Good to know](#good-to-know) · [Learn more](#learn-more) · [Platforms](#platforms-and-status) · [Working on Archive](#working-on-archive)

## A first look

This program, `list.c`, prints what is in an archive. You don't say what kind of
archive it is, or how it was compressed.

```c
#include <ghoti.io/archive/archive.h>
#include <ghoti.io/archive/fs.h>
#include <stdio.h>

int main(int argc, char ** argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: %s archive\n", argv[0]);
    return 2;
  }

  GARC_Archive * archive = NULL;
  GARC_Result result = garc_fs_open(argv[1], NULL, NULL, 0, &archive);
  if (result != GARC_OK) {
    fprintf(stderr, "%s\n", garc_result_string(result));
    return 1;
  }

  const GARC_Member * member = NULL;
  while ((result = garc_next(archive, &member)) == GARC_OK) {
    printf("%-9s %6llu  %.*s\n", garc_member_type_string(member->type),
        (unsigned long long)member->size, (int)member->name_length,
        member->name);
  }

  garc_close(archive);
  if (garc_result_is_error(result)) {  // The normal end is not an error.
    fprintf(stderr, "%s\n", garc_result_string(result));
    return 1;
  }
  return 0;
}
```

For a small archive it prints:

```text
file          10  todo.txt
directory      0  drafts
file          17  drafts/story.txt
symlink        0  today
```

## Get it

Archive comes with the Ghoti.io suite. Follow the
[suite's instructions](https://github.com/Ghoti-io/suite) to build and install
the libraries, then compile your program with:

```bash
cc -o list list.c $(pkg-config --cflags --libs ghoti.io-archive-0)
```

The suite's "Use a library in your program" section covers the setup this
command needs.

## What it can open

| Format | Read | Write | Notes |
| --- | --- | --- | --- |
| tar | yes | yes | Every common kind, including files with holes |
| Compressed tar | yes | yes | gzip, zstd, xz, bzip2 and lz4 are recognized; for Brotli and `.lzma` you must [ask](include/ghoti.io/archive/fs.h) |
| ZIP | yes | yes | Passwords, very large files, and archives split into parts |
| 7z | yes | yes | Passwords, including hidden file names; split archives can be read |
| `ar`, `cpio` | yes | yes | Not the oldest, binary kind of `cpio` |
| `shar` | no | yes | It is a shell script, so opening one means running it |

[Ghoti.io Compress](https://github.com/Ghoti-io/compress) does the compressing.
Use it directly for a single compressed file that is not an archive.

## What's in the box

Everything that touches your disk is in [`fs.h`](include/ghoti.io/archive/fs.h),
which you include separately. The rest,
[`archive.h`](include/ghoti.io/archive/archive.h), works on memory or on
functions you supply, and never opens a file.

| I want to... | Header | Start with |
| --- | --- | --- |
| Open an archive file | [`fs.h`](include/ghoti.io/archive/fs.h) | `garc_fs_open()` |
| Unpack it into a directory | [`fs.h`](include/ghoti.io/archive/fs.h) | `garc_fs_extract()` |
| Pack up a directory | [`fs.h`](include/ghoti.io/archive/fs.h) | `garc_fs_sink_create()`, `garc_fs_pack()` |
| Add, delete or rename files in an archive | [`fs.h`](include/ghoti.io/archive/fs.h) | `garc_fs_update_begin()` |
| Step through an archive and read what I need | [`reader.h`](include/ghoti.io/archive/reader.h) | `garc_next()`, `garc_find()`, `garc_read_member()` |
| Open one that needs a password | [`reader.h`](include/ghoti.io/archive/reader.h) | `garc_set_password()` |
| Build an archive one file at a time | [`writer.h`](include/ghoti.io/archive/writer.h) | `garc_writer_create()`, `garc_writer_add()` |
| Read from memory, a pipe or a socket | [`stream.h`](include/ghoti.io/archive/stream.h) | `garc_stream_create_memory()`, `garc_stream_create_callback()` |
| Write to memory, a pipe or a socket | [`sink.h`](include/ghoti.io/archive/sink.h) | `garc_sink_create_memory()`, `garc_sink_create_callback()` |
| Check a file name for tricks | [`name.h`](include/ghoti.io/archive/name.h) | `garc_name_check()` |

## More examples

### Unpack an archive

The directory must already exist. This gives up at the first thing it doesn't
trust, such as a name that would land outside the directory.

```c
#include <ghoti.io/archive/archive.h>
#include <ghoti.io/archive/fs.h>
#include <stdio.h>

int main(int argc, char ** argv) {
  if (argc != 3) {
    fprintf(stderr, "usage: %s archive directory\n", argv[0]);
    return 2;
  }

  GARC_Archive * archive = NULL;
  GARC_Result result = garc_fs_open(argv[1], NULL, NULL, 0, &archive);
  if (result == GARC_OK) {
    result = garc_fs_extract(archive, argv[2], GARC_FS_ALLOW_LINKS);
  }
  garc_close(archive);

  if (result != GARC_OK) {
    fprintf(stderr, "%s\n", garc_result_string(result));
    return 1;
  }
  return 0;
}
```

### Pack up a directory

This writes everything under `notes` to `notes.tar.gz`. The file appears only
when it is complete, so a failure can't leave half an archive behind.

```c
#include <ghoti.io/archive/archive.h>
#include <ghoti.io/archive/fs.h>
#include <stdio.h>

int main(void) {
  GARC_Sink * sink = NULL;
  GARC_Writer * writer = NULL;

  GARC_Result result = garc_fs_sink_create("notes.tar.gz", "gzip", NULL, 0,
      &sink);
  if (result == GARC_OK) {
    result = garc_writer_create(sink, GARC_FORMAT_TAR, NULL, &writer);
  }
  if (result == GARC_OK) {
    result = garc_fs_pack(writer, "notes", 0);
  }
  if (result == GARC_OK) {
    result = garc_writer_finish(writer);
  }
  if (result == GARC_OK) {
    result = garc_sink_finish(sink);  // Puts the finished file in place.
  }

  garc_writer_destroy(writer);
  garc_sink_destroy(sink);
  if (result != GARC_OK) {
    fprintf(stderr, "%s\n", garc_result_string(result));
    return 1;
  }
  return 0;
}
```

There are more programs in [`examples/`](examples), for each format and for
changing an archive that already exists.

## Good to know

- **Let `garc_fs_extract()` do the unpacking.** Archives can be built to write
  outside the directory you chose, and checking names is not enough to stop
  them. If you write the files yourself, [read this first](documentation/design.md#2-the-filesystem-is-not-this-librarys).
- **Extracting is strict.** It never overwrites a file, and it refuses links
  unless you pass `GARC_FS_ALLOW_LINKS`. When it stops early, the files it
  already wrote stay.
- **A name is not a C string.** Use `name_length` with it. Names come from
  whoever made the archive, so clean them up before printing them on a terminal.
  A member and its name last only until the next `garc_next()`.
- **Read a file to the end to know it is good.** That is when ZIP and 7z
  checksums are checked. A tar file has no checksum for its contents.
- **There are size limits, and you can change them.** The files in one archive
  may add up to 256 GiB unpacked. Lower that for archives you do not trust: a
  tiny file can unpack to an enormous one. Start from `garc_limits_default()`,
  which sets every limit, and pass the result to `garc_fs_open()`.
- **Dates are kept, owners are not.** `garc_fs_pack()` stores each file's
  modification time and `garc_fs_extract()` sets it again, unless you pass
  `GARC_FS_NO_TIMES`. Neither carries owners. To store one, add the file
  yourself with `garc_writer_add()`.
- **ZIP files are not compressed unless you ask.** Set `zip_method` to
  `GARC_ZIP_METHOD_DEFLATE` for a file that opens everywhere.
- **Some formats need to move around in the file.** You can read a tar or a ZIP
  from a pipe, but not a 7z. `garc_find()` doesn't work on compressed tar files;
  step through them instead.

## Learn more

- [The design](documentation/design.md): how each format is read and written,
  and why extracting works the way it does
- The comments in each header, which describe every function and option

For the full reference, run `make docs` and open `docs/html/index.html`.

## Platforms and status

Archive has not had its first release, so its API can still change.

| Platform | State |
| --- | --- |
| Linux | The main platform, tested with every change |
| Windows | Built with MinGW and tested under Wine, not yet on Windows itself. Symbolic links are not created there |
| macOS | Has build support, but no confirmed test results |

## Working on Archive

Archive needs three other libraries, which the suite installs for you:
[CUtil](https://github.com/Ghoti-io/cutil) for files and memory,
[Compress](https://github.com/Ghoti-io/compress) for compression, and
[Security](https://github.com/Ghoti-io/security) for passwords. The tests also
need [GoogleTest](https://github.com/google/googletest).

From the directory that holds `suite/` and `libs/`, after a local install:

```bash
export PKG_CONFIG_PATH="$PWD/.local/share/pkgconfig"
make -C libs/archive test PREFIX="$PWD/.local"
```

| Command | What it does |
| --- | --- |
| `make test` | Runs the tests |
| `make test-asan` | Runs them with memory and undefined-behavior checks |
| `make examples` | Builds the example programs |
| `make check-oracle` | Compares results with other archive tools (needs containers; run `make oracle-build` first) |
| `make fuzz` | Feeds the readers random input |
| `make help` | Lists everything else |

## License

LGPL-3.0-only. See [COPYING.LESSER](COPYING.LESSER) for the license, and
[COPYING](COPYING) for the GPL text it is written as additional permissions
on top of.

Contributions are not being accepted at this time; see
[CONTRIBUTING.md](CONTRIBUTING.md) for what is useful instead.
