/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Archive.
 *
 * Ghoti.io Archive is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io Archive is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * Codec internals, shared by the implementation and its tests.
 */

#ifndef GHOTI_IO_GARC_SRC_CODEC_CODEC_INTERNAL_H
#define GHOTI_IO_GARC_SRC_CODEC_CODEC_INTERNAL_H

#include <ghoti.io/archive/macros.h>

#include <ghoti.io/archive/allocator.h>
#include <ghoti.io/archive/core.h>
#include <ghoti.io/archive/stream.h>
#include <ghoti.io/compress/errors.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Map a `compress` status onto this library's.
 *
 * **Declared here rather than left static so that a test can enumerate every
 * row.** It is a translation table, and three of its eight rows are all a caller
 * of the public API can provoke - a corrupt stream, an unknown method, and the
 * decoder's output cap. The other five would be a wrong status arriving
 * silently: `GCOMP_ERR_MEMORY` reported as an internal error rather than
 * ::GARC_ERR_OOM is a caller who retries instead of freeing something. A table
 * whose rows no test reads is a table that gets one wrong.
 *
 * `GCOMP_ERR_LIMIT` is the row worth naming. In a `finish()` loop it means "more
 * to give, no room" and the callers handle it before reaching here; anywhere else
 * it is a cap in the decoder's options, which is a refusal with a status of its
 * own. Collapsing the two would make a decompression bomb and a small buffer the
 * same answer.
 *
 * @param status What `compress` said.
 * @return The equivalent ::GARC_Result.
 */
GARC_Result garc_codec_result(gcomp_status_t status);

/**
 * A decoder over one member's compressed range, with everything it owns.
 *
 * Three objects a caller would otherwise have to hold and tear down in order: a
 * bounded view of the compressed bytes, the options carrying the output cap, and
 * the decompressing stream over them. Bundled here rather than in the zip reader
 * so that **this file stays the only one that knows `compress` exists** - the
 * reader asks for a decoder by a method *name* and reads bytes out of a
 * ::GARC_Stream, which is the same shape as reading a stored member.
 */
typedef struct GARC_Member_Codec GARC_Member_Codec;

/**
 * Raw LZMA parameters for one zip method-14 member.
 *
 * Not a public type. The zip reader fills it from the member's header and
 * ::garc_member_codec_create() writes the `lzma.*` keys. NULL on that call
 * means the method is not LZMA.
 */
typedef struct {
  int64_t lc;                 ///< Literal context bits.
  int64_t lp;                 ///< Literal position bits.
  int64_t pb;                 ///< Position bits.
  uint64_t dict_size;         ///< Dictionary size, in bytes.
  uint64_t uncompressed_size; ///< The zip member's declared size.
} GARC_Member_Lzma;

/**
 * What a zip member of one of PKWARE's early methods says about itself outside
 * its data.
 *
 * Not a public type. Methods 2 to 5 (reduce) and 6 (implode) are raw streams with
 * no end marker, and the container carries the numbers the decoder needs: the
 * factor is in the method number, the implode dictionary and tree count are two
 * bits of the general purpose flags, and the unpacked size is the member's.
 * ::garc_member_codec_create() writes the keys. NULL on that call means the
 * method needs none (shrink needs none, nor does any other method).
 */
typedef struct {
  int64_t reduce_factor;      ///< 1 to 4 for reduce, 0 otherwise.
  uint64_t implode_dictionary; ///< 4096 or 8192 for implode, 0 otherwise.
  int implode_literal_tree;   ///< Whether implode carries a literal tree.
  uint64_t uncompressed_size; ///< The member's declared size.
} GARC_Member_Legacy;

/** What a zip method-98 member's two-byte header says. Not a public type. */
typedef struct {
  uint64_t order;       ///< 2 to 16.
  uint64_t memory_size; ///< The model's memory, in bytes: whole MiB to 256.
  int cut_off;          ///< Restoration method 1 rather than 0.
} GARC_Member_Ppmd;

/**
 * Create a decoder over the next @p compressed_length bytes of @p inner.
 *
 * @p inner is borrowed and is read from wherever it is: the caller seeks to the
 * member's data first. Nothing is read here, so a member whose data is never read
 * costs one allocation and no I/O.
 *
 * **@p max_output is the member's declared uncompressed size, and it moves the
 * cap in both directions.** A zip says how big each member is before any of its
 * bytes are read, so the exact bound is available - tighter than `compress`'s
 * default of 512 MiB for the small members a bomb hides among, and *looser* for
 * the legitimate member that is bigger than 512 MiB, which the default would
 * refuse. Passing no options at all would therefore be wrong twice over. Zero
 * sets no cap and so leaves that default, which is only right for a member that
 * declares nothing: whatever its stream holds, none of it is wanted.
 *
 * @param allocator For the objects created here. NULL uses the default.
 * @param inner Where the compressed bytes come from.
 * @param method A `compress` method name, e.g. `"deflate"`.
 * @param compressed_length How many bytes of @p inner belong to this member.
 * @param max_output The declared uncompressed size, or 0 to leave the
 *   decoder's own default.
 * @param lzma Raw LZMA parameters, or NULL when the method is not LZMA.
 *   When set, the decoder is given `lzma.raw` and the five keys the zip
 *   header would have carried. Not copied past this call: the options object
 *   keeps the values.
 * @param legacy Reduce or implode parameters, or NULL for every other method.
 * @param ppmd PPMd parameters, or NULL when the method is not PPMd.
 * @param out_codec Receives the decoder on success.
 * @return ::GARC_OK, ::GARC_ERR_UNSUPPORTED for a method `compress` does not
 *   have, ::GARC_ERR_INVALID, or ::GARC_ERR_OOM.
 */
GARC_Result garc_member_codec_create(const GARC_Allocator * allocator,
    GARC_Stream * inner, const char * method, uint64_t compressed_length,
    uint64_t max_output, const GARC_Member_Lzma * lzma,
    const GARC_Member_Legacy * legacy, const GARC_Member_Ppmd * ppmd,
    GARC_Member_Codec ** out_codec);

/**
 * Set the `ppmd8.*` keys.
 *
 * @param options The decoder's options.
 * @param ppmd The parameters.
 * @return ::GARC_OK or ::GARC_ERR_OOM.
 */
GARC_Result garc_codec_ppmd_options(
    gcomp_options_t * options, const GARC_Member_Ppmd * ppmd);

/**
 * The stream the decoded bytes come out of.
 *
 * @param codec The decoder.
 * @return Its output stream, owned by @p codec.
 */
GARC_Stream * garc_member_codec_stream(GARC_Member_Codec * codec);

/**
 * Destroy a decoder and everything it owns. NULL is ignored.
 *
 * @param codec The decoder.
 */
void garc_member_codec_destroy(GARC_Member_Codec * codec);

/**
 * Let a decoder take any dictionary the LZMA formats can declare.
 *
 * `compress` refuses one above 1.5 GiB unless told otherwise. The decoder's
 * window grows with what has been decoded, so a size that is only declared costs
 * nothing, and refusing it refuses an archive 7-Zip reads.
 *
 * @param options The options of an `lzma` or `xz` decoder.
 * @return ::GARC_OK or ::GARC_ERR_OOM.
 */
GARC_Result garc_codec_any_dictionary(gcomp_options_t * options);

/**
 * Have a decompressing stream destroy the options it was made with.
 *
 * The decoder keeps the pointer it is given, so options made for one stream have
 * to outlive it and nobody else is left to free them.
 *
 * @param stream A stream from ::garc_stream_create_decompress().
 * @param options What it was created with, owned by it from here on, or NULL.
 */
void garc_codec_stream_own_options(
    GARC_Stream * stream, gcomp_options_t * options);

/**
 * Make a decompressing stream stop at the end of its codec stream.
 *
 * Without this, bytes after a complete codec stream are ::GARC_ERR_CORRUPT,
 * which is right for a `tar.gz` and wrong for a zip member whose end only the
 * codec can find: there what follows is the data descriptor and the next local
 * header, read ahead into the staging buffer.
 *
 * @param stream A stream from ::garc_stream_create_decompress().
 */
void garc_codec_stream_stop_at_end(GARC_Stream * stream);

/**
 * The bytes a stopped-at-end stream read past the codec stream's end.
 *
 * They come in two pieces, in this order: what the decoder itself kept from an
 * earlier call (deflate's bit buffer holds up to eight bytes ahead; see
 * `gcomp_decoder_unconsumed()`), then what is still staged here. A caller
 * putting them back in front of the stream puts back the staged piece first.
 * Valid once the stream has returned its end, until it is destroyed.
 *
 * @param stream A stream given ::garc_codec_stream_stop_at_end().
 * @param out_kept Receives the decoder's kept bytes, or NULL.
 * @param out_kept_length Receives how many.
 * @param out_staged Receives the staged bytes.
 * @param out_staged_length Receives how many.
 */
void garc_codec_stream_leftover(const GARC_Stream * stream,
    const uint8_t ** out_kept, size_t * out_kept_length,
    const uint8_t ** out_staged, size_t * out_staged_length);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GARC_SRC_CODEC_CODEC_INTERNAL_H
