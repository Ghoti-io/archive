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
 * PPMd in both containers: zip's method 98 (variant I, behind two bytes) and
 * 7z's coder 03 04 01 (variant H, with five bytes of properties).
 *
 * That the codecs agree with 7-Zip is `compress`'s to show, and that the
 * archives 7-Zip wrote are read is the fixtures' (sevenzip-ppmd.zip, ppmd.7z).
 * What is here is the container's half: that the parameters reach the decoder,
 * which every option is turned to show, and what is refused and with which
 * status.
 */

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include <ghoti.io/compress/options.h>

#include "sevenz_coders.h"
#include "test_helpers.h"
#include "zip_builder.h"

using garctest::BufferSource;
using garctest::SzFolder;
using garctest::ZipBuilder;

namespace {

/** Text with enough noise in it that the model keeps growing. */
std::string prose(size_t length) {
  static const char * w[] = {"the ", "quick ", "brown ", "fox ", "jumps ",
      "over ", "lazy ", "dog ", "and ", "then ", "sleeps. "};
  std::string out;
  uint32_t seed = 7u;
  while (out.size() < length) {
    seed = seed * 1103515245u + 12345u;
    out += w[(seed >> 16) % 11u];
    if ((seed >> 30) == 0u) {
      out += std::to_string(seed);
    }
  }
  out.resize(length);
  return out;
}

struct Key {
  const char * name;
  uint64_t value;
  bool is_bool;
};

std::string pack(const char * method, const std::vector<Key> & keys,
    const std::string & plain) {
  gcomp_options_t * options = nullptr;
  if (gcomp_options_create(&options) != GCOMP_OK) {
    return std::string();
  }
  for (const Key & key : keys) {
    EXPECT_EQ(key.is_bool
            ? gcomp_options_set_bool(options, key.name, key.value != 0)
            : gcomp_options_set_uint64(options, key.name, key.value),
        GCOMP_OK) << key.name;
  }
  std::string out;
  GARC_Sink * memory = nullptr;
  GARC_Sink * packer = nullptr;
  EXPECT_EQ(garc_sink_create_memory(&memory), GARC_OK);
  EXPECT_EQ(garc_sink_create_compress(memory, method, options, &packer),
      GARC_OK);
  if (packer) {
    EXPECT_EQ(garc_sink_write(packer, plain.data(), plain.size()), GARC_OK);
    EXPECT_EQ(garc_sink_finish(packer), GARC_OK);
    const void * bytes = nullptr;
    size_t length = 0;
    EXPECT_EQ(garc_sink_data(memory, &bytes, &length), GARC_OK);
    out.assign(static_cast<const char *>(bytes), length);
  }
  garc_sink_destroy(packer);
  garc_sink_destroy(memory);
  gcomp_options_destroy(options);
  return out;
}

/** Method 98's two bytes. */
std::string header98(unsigned order, unsigned mib, unsigned restore) {
  const unsigned word = (order - 1u) | ((mib - 1u) << 4) | (restore << 12);
  return {static_cast<char>(word), static_cast<char>(word >> 8)};
}

/** A method-98 member's data, as its header says it was made. */
std::string member98(unsigned order, unsigned mib, bool cut,
    const std::string & plain) {
  return header98(order, mib, cut)
      + pack("ppmd8", {{"ppmd8.order", order, false},
                          {"ppmd8.memory_size", uint64_t(mib) << 20, false},
                          {"ppmd8.cut_off", cut, true}},
          plain);
}

void add98(ZipBuilder & builder, const std::string & name,
    const std::string & packed, const std::string & plain) {
  builder.add(name, packed);
  builder.last().method = GARC_ZIP_METHOD_PPMD;
  builder.last().crc = ZipBuilder::crc32(plain);
  builder.last().override_sizes = true;
  builder.last().central_compressed_size = static_cast<uint32_t>(packed.size());
  builder.last().central_size = static_cast<uint32_t>(plain.size());
  builder.last().override_local_size = true;
  builder.last().local_size = static_cast<uint32_t>(plain.size());
}

struct Got {
  std::string name;
  std::string data;
  GARC_Result status = GARC_ERR_INTERNAL;
};

struct Walk {
  GARC_Result open = GARC_ERR_INTERNAL;
  GARC_Result end = GARC_ERR_INTERNAL;
  std::vector<Got> members;
};

struct How {
  bool pipe = false;
  uint64_t cap = GARC_DEFAULT_MAX_PPMD_MEMORY;
  std::string password;
  bool read = true;
};

template <typename Bytes> Walk walk(const Bytes & bytes, const How & how = How()) {
  Walk w;
  GARC_Limits limits;
  garc_limits_default(&limits);
  limits.max_ppmd_memory = how.cap;
  BufferSource source(bytes.data(), bytes.size(), !how.pipe, !how.pipe);
  GARC_Stream * stream = nullptr;
  EXPECT_EQ(garc_stream_create_callback(source.callbacks(), &stream), GARC_OK);
  GARC_Archive * archive = nullptr;
  w.open = garc_open(stream, &limits, &archive);
  if (w.open == GARC_OK) {
    if (!how.password.empty()) {
      EXPECT_EQ(garc_set_password(
                    archive, how.password.data(), how.password.size()),
          GARC_OK);
    }
    const GARC_Member * member = nullptr;
    while ((w.end = garc_next(archive, &member)) == GARC_OK) {
      Got got;
      got.name.assign(member->name, member->name_length);
      if (how.read) {
        char buffer[1000];
        size_t n = 0;
        while ((got.status = garc_read_member(
                    archive, buffer, sizeof(buffer), &n))
                == GARC_OK
            && n) {
          got.data.append(buffer, n);
        }
      }
      w.members.push_back(got);
    }
  }
  garc_close(archive);
  garc_stream_destroy(stream);
  return w;
}

/** A 7z of one file through PPMd alone, with the properties as given. */
std::string sevenz(const std::string & props, const std::string & packed,
    const std::string & plain) {
  SzFolder f;
  f.coders.push_back({std::string("\x03\x04\x01", 3), 1, props});
  f.packed = {0};
  f.unpack = {plain.size()};
  return garctest::sz_folder_archive({packed}, f, "f", plain);
}

std::string props_h(unsigned order, uint32_t memory) {
  std::string p(1, static_cast<char>(order));
  for (unsigned i = 0; i < 4u; ++i) {
    p.push_back(static_cast<char>(memory >> (8u * i)));
  }
  return p;
}

std::string pack_h(unsigned order, uint32_t memory, const std::string & plain) {
  return pack("ppmd7",
      {{"ppmd7.order", order, false}, {"ppmd7.memory_size", memory, false},
          {"ppmd7.end_mark", 0, true}},
      plain);
}

} // namespace

TEST(ZipPpmd, TheHeaderReachesTheDecoder) {
  // A megabyte is filled more than once by this, so the order, the size and
  // what is done when it is full all change the bytes.
  const std::string plain = prose(200000);
  for (const bool pipe : {false, true}) {
    SCOPED_TRACE(pipe);
    How how;
    how.pipe = pipe;
    for (const unsigned order : {2u, 8u, 16u}) {
      for (const bool cut : {false, true}) {
        SCOPED_TRACE(order * 10u + cut);
        const std::string packed = member98(order, 1, cut, plain);
        ZipBuilder builder;
        add98(builder, "a", packed, plain);
        const Walk w = walk(builder.build(), how);
        EXPECT_EQ(w.end, GARC_END);
        ASSERT_EQ(w.members.size(), 1u);
        EXPECT_EQ(w.members[0].status, GARC_OK);
        EXPECT_TRUE(w.members[0].data == plain);
      }
    }
    // The controls: each field turned alone, the stream left as it was.
    const std::string packed = member98(16, 1, false, plain).substr(2);
    for (const std::string & wrong :
        {header98(15, 1, 0), header98(16, 2, 0), header98(16, 1, 1)}) {
      ZipBuilder builder;
      add98(builder, "a", wrong + packed, plain);
      const Walk w = walk(builder.build(), how);
      ASSERT_EQ(w.members.size(), 1u);
      EXPECT_NE(w.members[0].status, GARC_OK);
    }
  }
}

TEST(ZipPpmd, AHeaderThatCannotBeReadRefusesTheDataAndNotTheWalk) {
  const std::string plain = prose(500);
  const std::string good = member98(8, 16, false, plain);
  const struct {
    std::string header;
    uint64_t cap;
    GARC_Result status;
  } cases[] = {
    {header98(1, 16, 0), 0, GARC_ERR_CORRUPT},
    {header98(8, 16, 2), 0, GARC_ERR_UNSUPPORTED},
    {header98(8, 16, 3), 0, GARC_ERR_CORRUPT},
    {header98(8, 16, 15), 0, GARC_ERR_CORRUPT},
    {header98(8, 16, 0), (16u << 20) - 1u, GARC_ERR_LIMIT_PPMD_MEMORY},
    {header98(8, 16, 0), 16u << 20, GARC_OK},
    {header98(8, 16, 0), 0, GARC_OK},
  };
  for (const auto & one : cases) {
    for (const bool pipe : {false, true}) {
      for (const bool read : {false, true}) {
        SCOPED_TRACE(garc_result_string(one.status));
        SCOPED_TRACE(pipe);
        ZipBuilder builder;
        add98(builder, "a", one.header + good.substr(2), plain);
        builder.add("b", "after");
        How how;
        how.pipe = pipe;
        how.cap = one.cap;
        how.read = read;
        const Walk w = walk(builder.build(), how);
        EXPECT_EQ(w.end, GARC_END);
        ASSERT_EQ(w.members.size(), 2u);
        if (read) {
          EXPECT_EQ(w.members[0].status, one.status);
          EXPECT_EQ(w.members[0].data, one.status == GARC_OK ? plain : "");
          EXPECT_EQ(w.members[1].data, "after");
        }
      }
    }
  }
}

TEST(ZipPpmd, AMemberTooShortForItsHeaderIsCorrupt) {
  for (const bool pipe : {false, true}) {
    for (const size_t length : {size_t(0), size_t(1)}) {
      ZipBuilder builder;
      add98(builder, "a", std::string(length, '\x17'), "plain");
      How how;
      how.pipe = pipe;
      EXPECT_EQ(walk(builder.build(), how).end, GARC_ERR_CORRUPT);
    }
  }
}

TEST(ZipPpmd, NoChangedByteReadsAsSuccessWithOtherData) {
  const std::string plain = prose(300);
  const std::string good = member98(8, 1, false, plain);
  size_t refused = 0;
  for (size_t i = 0; i < good.size(); ++i) {
    std::string bad = good;
    bad[i] = static_cast<char>(bad[i] ^ 0x10);
    ZipBuilder builder;
    add98(builder, "a", bad, plain);
    How how;
    how.cap = 4u << 20;
    const Walk w = walk(builder.build(), how);
    ASSERT_EQ(w.members.size(), 1u) << i;
    if (w.members[0].status == GARC_OK) {
      EXPECT_EQ(w.members[0].data, plain) << i;
    }
    else {
      ++refused;
    }
  }
  EXPECT_GT(refused, good.size() / 2u);
}

TEST(ZipPpmd, UnderZipCryptoABadHeaderMayBeThePassword) {
  const std::string plain = prose(500);
  const std::string password = "secret";
  for (const bool good : {true, false}) {
    std::string clear = member98(6, 1, true, plain);
    if (!good) {
      clear.replace(0, 2, header98(1, 1, 0));
    }
    const uint32_t crc = ZipBuilder::crc32(plain);
    ZipBuilder builder;
    add98(builder, "a",
        garctest::zipcrypto_encrypt(password.c_str(),
            clear, static_cast<uint8_t>(crc >> 24)),
        plain);
    builder.last().flags = 1u;
    How how;
    how.password = password;
    const Walk w = walk(builder.build(), how);
    EXPECT_EQ(w.end, GARC_END);
    ASSERT_EQ(w.members.size(), 1u);
    EXPECT_EQ(w.members[0].status,
        good ? GARC_OK : GARC_ERR_PASSWORD_OR_CORRUPT);
    EXPECT_EQ(w.members[0].data, good ? plain : "");
  }
}

TEST(ZipPpmd, APipeFindsTheEndOfAMemberWhoseSizeFollowsIt) {
  // Written with descriptors, so only the end mark says where each one stops.
  GARC_Sink * sink = nullptr;
  ASSERT_EQ(garc_sink_create_memory(&sink), GARC_OK);
  GARC_Writer_Options options;
  garc_writer_options_default(&options);
  options.zip_method = GARC_ZIP_METHOD_PPMD;
  options.zip_sizes = GARC_ZIP_SIZES_DESCRIPTOR;
  GARC_Writer * writer = nullptr;
  ASSERT_EQ(garc_writer_create(sink, GARC_FORMAT_ZIP, &options, &writer),
      GARC_OK);
  const std::vector<std::string> plains = {prose(40000), "", prose(7)};
  for (size_t i = 0; i < plains.size(); ++i) {
    const std::string name(1, static_cast<char>('a' + i));
    GARC_Member member;
    std::memset(&member, 0, sizeof(member));
    member.type = GARC_MEMBER_FILE;
    member.name = name.data();
    member.name_length = name.size();
    member.size = plains[i].size();
    member.mode = 0644;
    member.mode_valid = 1;
    ASSERT_EQ(garc_writer_add(writer, &member), GARC_OK);
    ASSERT_EQ(garc_writer_write(writer, plains[i].data(), plains[i].size()),
        GARC_OK);
  }
  ASSERT_EQ(garc_writer_finish(writer), GARC_OK);
  garc_writer_destroy(writer);
  const void * data = nullptr;
  size_t length = 0;
  ASSERT_EQ(garc_sink_data(sink, &data, &length), GARC_OK);
  const std::string bytes(static_cast<const char *>(data), length);
  garc_sink_destroy(sink);

  for (const bool read : {true, false}) {
    How how;
    how.pipe = true;
    how.read = read;
    const Walk w = walk(bytes, how);
    EXPECT_EQ(w.end, GARC_END);
    ASSERT_EQ(w.members.size(), plains.size());
    for (size_t i = 0; read && i < plains.size(); ++i) {
      EXPECT_EQ(w.members[i].status, GARC_OK);
      EXPECT_EQ(w.members[i].data, plains[i]);
    }
  }
  // Refused, its end cannot be found, so the walk stops there and says why.
  How how;
  how.pipe = true;
  how.cap = 1u << 20;
  const Walk w = walk(bytes, how);
  EXPECT_EQ(w.end, GARC_ERR_LIMIT_PPMD_MEMORY);
  ASSERT_EQ(w.members.size(), 1u);
  EXPECT_EQ(w.members[0].status, GARC_ERR_LIMIT_PPMD_MEMORY);
}

TEST(SevenZPpmd, ThePropertiesReachTheDecoder) {
  const std::string plain = prose(100000);
  for (const unsigned order : {2u, 6u, 64u}) {
    for (const uint32_t memory : {2048u, 100000u, 1u << 20}) {
      SCOPED_TRACE(order);
      SCOPED_TRACE(memory);
      const std::string packed = pack_h(order, memory, plain);
      const Walk w = walk(sevenz(props_h(order, memory), packed, plain));
      EXPECT_EQ(w.end, GARC_END);
      ASSERT_EQ(w.members.size(), 1u);
      EXPECT_EQ(w.members[0].status, GARC_OK);
      EXPECT_TRUE(w.members[0].data == plain);
    }
  }
  // The controls: one property turned, the stream left as it was. The memory
  // has to be small enough to fill and large enough for the order to matter.
  const std::string packed = pack_h(6, 100000, plain);
  for (const std::string & wrong : {props_h(5, 100000), props_h(6, 148000)}) {
    const Walk bad = walk(sevenz(wrong, packed, plain));
    ASSERT_EQ(bad.members.size(), 1u);
    EXPECT_NE(bad.members[0].status, GARC_OK);
  }
}

TEST(SevenZPpmd, PropertiesOutOfRangeAreUnsupportedAndTheMemoryIsCapped) {
  const std::string plain = prose(500);
  const std::string packed = pack_h(6, 1u << 20, plain);
  const std::string good = props_h(6, 1u << 20);
  const struct {
    std::string props;
    uint64_t cap;
    GARC_Result status;
  } cases[] = {
    {good, 0, GARC_OK},
    {good + "x", 0, GARC_OK}, // 7-Zip ignores what follows the five
    {good, 1u << 20, GARC_OK},
    {good, (1u << 20) - 1u, GARC_ERR_LIMIT_PPMD_MEMORY},
    {props_h(6, 0xFFFFFFFFu - 36u), GARC_DEFAULT_MAX_PPMD_MEMORY,
        GARC_ERR_LIMIT_PPMD_MEMORY},
    {good.substr(0, 4), 0, GARC_ERR_UNSUPPORTED},
    {"", 0, GARC_ERR_UNSUPPORTED},
    {props_h(1, 1u << 20), 0, GARC_ERR_UNSUPPORTED},
    {props_h(65, 1u << 20), 0, GARC_ERR_UNSUPPORTED},
    {props_h(6, 2047), 0, GARC_ERR_UNSUPPORTED},
    {props_h(6, 0xFFFFFFFFu - 35u), 0, GARC_ERR_UNSUPPORTED},
  };
  for (const auto & one : cases) {
    SCOPED_TRACE(testing::PrintToString(one.props));
    How how;
    how.cap = one.cap;
    const Walk w = walk(sevenz(one.props, packed, plain), how);
    EXPECT_EQ(w.end, GARC_END); // listed, whatever its data is
    ASSERT_EQ(w.members.size(), 1u);
    EXPECT_EQ(w.members[0].status, one.status);
    EXPECT_EQ(w.members[0].data, one.status == GARC_OK ? plain : "");
  }
}

TEST(SevenZPpmd, NoChangedByteReadsAsSuccessWithOtherData) {
  const std::string plain = prose(300);
  const std::string good = pack_h(6, 1u << 20, plain);
  size_t refused = 0;
  for (size_t i = 0; i < good.size(); ++i) {
    std::string bad = good;
    bad[i] = static_cast<char>(bad[i] ^ 0x10);
    const Walk w = walk(sevenz(props_h(6, 1u << 20), bad, plain));
    ASSERT_EQ(w.members.size(), 1u) << i;
    if (w.members[0].status == GARC_OK) {
      EXPECT_EQ(w.members[0].data, plain) << i;
    }
    else {
      ++refused;
    }
  }
  EXPECT_GT(refused, good.size() / 2u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
