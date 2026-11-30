// SPDX-License-Identifier: GPL-2.0-only
/*
 * nwf1 DISK DIR: the files of the Nerves disk's Wi-Fi firmware region, into
 * DIR. The helper on iOS fills the region with Apple's BCM4329 firmware and
 * NVRAM, which may not be shipped:
 *
 *   offset 0   "NWF1"
 *          4   u32 LE: number of files (at most 8)
 *          8   u32 LE: total length of the region's used part
 *         12   u32 LE: CRC-32 of bytes 16..used
 *         16   per file: 32-byte NUL-padded name, u32 LE length, data,
 *              padding to 4 bytes
 *
 * Exit status 0 when every file was written, 1 when the region holds none
 * or fails a check (the reason on stderr), 2 on a usage error.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* fwup_include/fwup-common.conf: after the firmware environment */
#define REGION_OFFSET	(1024 * 1024 + 128 * 1024)
#define REGION_SIZE	(768 * 1024)
#define HEADER		16
#define NAME_LEN	32
#define MAX_FILES	8

static uint8_t region[REGION_SIZE];

static uint32_t le32(const uint8_t *p)
{
	return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24;
}

/* The CRC-32 of zlib and of the U-Boot environment. */
static uint32_t crc32(const uint8_t *p, size_t n)
{
	uint32_t c = 0xffffffff;

	while (n--) {
		c ^= *p++;
		for (int k = 0; k < 8; k++)
			c = c >> 1 ^ (0xedb88320 & -(c & 1));
	}
	return ~c;
}

static int bad(const char *why)
{
	fprintf(stderr, "the Wi-Fi firmware region %s\n", why);
	return 1;
}

static int write_file(const char *dir, const char *name, const uint8_t *data, uint32_t len)
{
	char path[256];
	int fd;

	snprintf(path, sizeof(path), "%s/%s", dir, name);
	fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
	if (fd < 0) {
		fprintf(stderr, "%s: %s\n", path, strerror(errno));
		return 1;
	}
	while (len) {
		ssize_t r = write(fd, data, len);

		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0) {
			fprintf(stderr, "%s: %s\n", path, r < 0 ? strerror(errno) : "short write");
			close(fd);
			return 1;
		}
		data += r;
		len -= r;
	}
	return close(fd) ? 1 : 0;
}

int main(int argc, char **argv)
{
	uint32_t count, used, off;
	size_t got = 0;
	int fd;

	if (argc != 3) {
		fprintf(stderr, "usage: nwf1 DISK DIR\n");
		return 2;
	}
	fd = open(argv[1], O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "%s: %s\n", argv[1], strerror(errno));
		return 1;
	}
	while (got < sizeof(region)) {
		ssize_t r = pread(fd, region + got, sizeof(region) - got, REGION_OFFSET + got);

		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0) {
			fprintf(stderr, "%s: %s\n", argv[1], r < 0 ? strerror(errno) : "too small");
			close(fd);
			return 1;
		}
		got += r;
	}
	close(fd);

	if (memcmp(region, "NWF1", 4))
		return bad("is empty");
	count = le32(region + 4);
	used = le32(region + 8);
	if (count == 0 || count > MAX_FILES)
		return bad("has a wrong number of files");
	if (used < HEADER || used > REGION_SIZE)
		return bad("has a wrong length");
	if (crc32(region + HEADER, used - HEADER) != le32(region + 12))
		return bad("fails its CRC");

	/* every entry is checked before anything is written */
	for (int pass = 0; pass < 2; pass++) {
		off = HEADER;
		for (uint32_t i = 0; i < count; i++) {
			const char *name = (const char *)region + off;
			size_t name_len;
			uint32_t len;

			if (used - off < NAME_LEN + 4)
				return bad("ends inside an entry");
			name_len = strnlen(name, NAME_LEN);
			if (name_len == 0 || name_len == NAME_LEN || strchr(name, '/') ||
			    !strcmp(name, ".") || !strcmp(name, ".."))
				return bad("has a file with a wrong name");
			len = le32(region + off + NAME_LEN);
			off += NAME_LEN + 4;
			if (len > used - off)
				return bad("ends inside a file");
			if (pass && write_file(argv[2], name, region + off, len))
				return 1;
			off += len;
			off += -off & 3;
			if (off > used)
				off = used;
		}
	}
	return 0;
}
