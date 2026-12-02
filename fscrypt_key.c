/* vi: set sw=4 ts=4: */
/*
 * fscrypt_key - manage a native fscrypt (v2 policy) directory with a
 * passphrase, without the Go fscrypt tool.
 *
 * Copyright (C) 2026 Massimo Bollati
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 *
 * Encryption is done by the kernel (ext4/F2FS fscrypt). Here we only:
 *   1) keep a random 64-byte master key in a small key file, masked with
 *      SHA-512(yescrypt(passphrase, random salt)); yescrypt is libbb's
 *      (the one used by cryptpw), memory-hard, default 256 MiB / ~1 s;
 *   2) hand the master key to the kernel (FS_IOC_ADD_ENCRYPTION_KEY).
 *      The kernel returns the key identifier: if it differs from the one
 *      in the directory policy, the passphrase is wrong and the key is
 *      removed again. No other check is needed.
 * Changing the passphrase rewrites only the key file.
 *
 * Key file (default DIR.fskey), one text line:
 *   fskey1 $y$<params>$<salt> <128 hex chars: master key XOR mask>
 *
 * Usage:  fscrypt_key init|unlock|lock|passwd|status DIR [KEYFILE]
 * Passphrase from $FSCRYPT_PASSPHRASE (new one for passwd: $FSCRYPT_NEWPASS),
 * prompted if interactive, else one line each from stdin.
 */

//config:config FSCRYPT_KEY
//config:	bool "fscrypt_key (3 kb)"
//config:	default n
//config:	depends on USE_BB_CRYPT_YES
//config:	help
//config:	Create, unlock and lock native fscrypt (v2 policy) directories
//config:	on ext4/F2FS using a passphrase. The master key is stored in a
//config:	small key file, masked with a yescrypt-derived key (libbb).

//applet:IF_FSCRYPT_KEY(APPLET(fscrypt_key, BB_DIR_SBIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_FSCRYPT_KEY) += fscrypt_key.o

//usage:#define fscrypt_key_trivial_usage
//usage:       "init|unlock|lock|passwd|status DIR [KEYFILE]"
//usage:#define fscrypt_key_full_usage "\n\n"
//usage:       "Manage fscrypt directory DIR (v2 policy, AES-256-XTS/CTS)\n"
//usage:     "\n	init	Encrypt empty DIR with a new random key"
//usage:     "\n	unlock	Add the key to the kernel"
//usage:     "\n	lock	Remove the key (all users)"
//usage:     "\n	passwd	Change passphrase (rewrites KEYFILE only)"
//usage:     "\n	status	Show whether DIR is unlocked"
//usage:     "\n"
//usage:     "\nKEYFILE defaults to DIR.fskey. Passphrase from $FSCRYPT_PASSPHRASE"
//usage:     "\n(new one: $FSCRYPT_NEWPASS), prompted if interactive, else stdin."

#include "libbb.h"
#include <linux/fscrypt.h>

#define KEY_SIZE   64
#define ID_SIZE    FSCRYPT_KEY_IDENTIFIER_SIZE
#define MAGIC      "fskey1"
/* yescrypt N: '9' = 16 MiB (cryptpw default) ... 'D' = 256 MiB */
#define COST_CHAR  'D'

/* ---- passphrase input ------------------------------------------------ */

static char *get_pass(const char *env, const char *prompt)
{
	char *s = getenv(env);

	if (s)
		s = xstrdup(s);
	else if (isatty(STDIN_FILENO))
		s = bb_ask_noecho_stdin(prompt);
	else
		s = xmalloc_fgetline(stdin);
	if (!s)
		bb_error_msg_and_die("no passphrase");
	if (!s[0])
		bb_error_msg_and_die("empty passphrase");
	return s;
}

static char *get_new_pass(const char *env)
{
	char *s = get_pass(env, "New passphrase: ");

	if (!getenv(env) && isatty(STDIN_FILENO)) {
		char *s2 = get_pass(env, "Repeat: ");
		if (strcmp(s, s2) != 0)
			bb_error_msg_and_die("passphrases differ");
		memset(s2, 0, strlen(s2));
		free(s2);
	}
	return s;
}

/* The master key (random, 64 bytes) */
static uint8_t fk_master[KEY_SIZE];

/* ---- key masking: SHA-512(yescrypt(pass, setting)) ------------------- */

static void make_mask(const char *pass, const char *setting, uint8_t mask[KEY_SIZE])
{
	sha512_ctx_t ctx;
	char *h = pw_encrypt(pass, setting, 1);

	sha512_begin(&ctx);
	sha512_hash(&ctx, h, strlen(h));
	sha512_end(&ctx, mask);
	memset(h, 0, strlen(h));
	free(h);
}

static void xor_key(uint8_t *dst, const uint8_t *a, const uint8_t *b)
{
	int i;
	for (i = 0; i < KEY_SIZE; i++)
		dst[i] = a[i] ^ b[i];
}

/* ---- key file ------------------------------------------------------- */

static void read_keyfile(const char *kf, char *setting, uint8_t wrapped[KEY_SIZE])
{
	char *buf = xmalloc_xopen_read_close(kf, NULL);
	char magic[8], hex[2 * KEY_SIZE + 2];

	if (sscanf(buf, "%7s %63s %129s", magic, setting, hex) != 3
	 || strcmp(magic, MAGIC) != 0
	 || strncmp(setting, "$y$", 3) != 0
	 || strlen(hex) != 2 * KEY_SIZE
	 || !hex2bin((char *)wrapped, hex, KEY_SIZE)
	) {
		bb_error_msg_and_die("%s: bad key file", kf);
	}
	free(buf);
}

/* Write atomically (KEYFILE.new + rename); excl: refuse to replace */
static void write_keyfile(const char *kf, const char *pass, int excl)
{
	char salt[MAX_PW_SALT_LEN];
	char hex[2 * KEY_SIZE + 1];
	uint8_t mask[KEY_SIZE], wrapped[KEY_SIZE];
	char *tmp, *line;
	int fd;

	crypt_make_pw_salt(salt, "yescrypt");   /* "$y$j9T$<22 chars>" */
	salt[4] = COST_CHAR;
	make_mask(pass, salt, mask);
	xor_key(wrapped, fk_master, mask);
	*bin2hex(hex, (char *)wrapped, KEY_SIZE) = '\0';
	line = xasprintf(MAGIC" %s %s\n", salt, hex);

	tmp = xasprintf("%s.new", kf);
	fd = xopen3(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	xwrite(fd, line, strlen(line));
	if (fsync(fd) != 0)
		bb_simple_perror_msg_and_die("fsync");
	close(fd);
	if (excl && access(kf, F_OK) == 0) {
		unlink(tmp);
		bb_error_msg_and_die("%s exists", kf);
	}
	xrename(tmp, kf);
	memset(mask, 0, sizeof(mask));
	free(line);
	free(tmp);
}

/* ---- kernel ioctls -------------------------------------------------- */

static void spec_id(struct fscrypt_key_specifier *s, const uint8_t id[ID_SIZE])
{
	s->type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
	memcpy(s->u.identifier, id, ID_SIZE);
}

/* Identifier of DIR's v2 policy */
static void dir_id(int fd, uint8_t id[ID_SIZE])
{
	struct fscrypt_get_policy_ex_arg a;

	memset(&a, 0, sizeof(a));
	a.policy_size = sizeof(a.policy);
	if (ioctl(fd, FS_IOC_GET_ENCRYPTION_POLICY_EX, &a) != 0) {
		if (errno == ENODATA)
			bb_simple_error_msg_and_die("directory is not encrypted");
		bb_simple_perror_msg_and_die("get policy");
	}
	if (a.policy.version != FSCRYPT_POLICY_V2)
		bb_simple_error_msg_and_die("not a v2 policy");
	memcpy(id, a.policy.v2.master_key_identifier, ID_SIZE);
}

/* Give fk_master to the kernel, return its identifier */
static void add_key(int fd, uint8_t id[ID_SIZE])
{
	struct fscrypt_add_key_arg *a = xzalloc(sizeof(*a) + KEY_SIZE);

	a->key_spec.type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
	a->raw_size = KEY_SIZE;
	memcpy(a->raw, fk_master, KEY_SIZE);
	if (ioctl(fd, FS_IOC_ADD_ENCRYPTION_KEY, a) != 0)
		bb_simple_perror_msg_and_die("add key");
	memcpy(id, a->key_spec.u.identifier, ID_SIZE);
	memset(a, 0, sizeof(*a) + KEY_SIZE);
	free(a);
}

/* Returns removal_status_flags, or -1 with errno set */
static int remove_key(int fd, const uint8_t id[ID_SIZE])
{
	struct fscrypt_remove_key_arg r;

	memset(&r, 0, sizeof(r));
	spec_id(&r.key_spec, id);
	if (ioctl(fd, FS_IOC_REMOVE_ENCRYPTION_KEY_ALL_USERS, &r) != 0)
		return -1;
	return r.removal_status_flags;
}

/* Our own fd on DIR keeps its inode busy, so the kernel could not fully
 * lock it. Close it and use the parent directory instead (any file on the
 * same filesystem will do), unless DIR is the root of the filesystem. */
static int release_dir(int fd, const char *dir)
{
	struct stat sd, sp;
	char *up = xasprintf("%s/..", dir);
	int pfd = open(up, O_RDONLY | O_DIRECTORY);

	free(up);
	if (pfd >= 0 && fstat(fd, &sd) == 0 && fstat(pfd, &sp) == 0
	 && sd.st_dev == sp.st_dev
	) {
		close(fd);
		return pfd;
	}
	if (pfd >= 0)
		close(pfd);
	return fd;
}

static int key_status(int fd, const uint8_t id[ID_SIZE])
{
	struct fscrypt_get_key_status_arg s;

	memset(&s, 0, sizeof(s));
	spec_id(&s.key_spec, id);
	if (ioctl(fd, FS_IOC_GET_ENCRYPTION_KEY_STATUS, &s) != 0)
		bb_simple_perror_msg_and_die("key status");
	return s.status;
}

/* Unmask with the passphrase and check it against the directory.
 * Leaves the key added in the kernel. */
static void unlock_with(int fd, const char *kf, const char *pass)
{
	char setting[64];
	uint8_t wrapped[KEY_SIZE], mask[KEY_SIZE];
	uint8_t want[ID_SIZE], got[ID_SIZE];

	read_keyfile(kf, setting, wrapped);
	dir_id(fd, want);
	make_mask(pass, setting, mask);
	xor_key(fk_master, wrapped, mask);
	memset(mask, 0, sizeof(mask));
	add_key(fd, got);
	if (memcmp(got, want, ID_SIZE) != 0) {
		remove_key(fd, got);
		bb_simple_error_msg_and_die("wrong passphrase");
	}
}

/* ---- applet main ---------------------------------------------------- */

int fscrypt_key_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int fscrypt_key_main(int argc UNUSED_PARAM, char **argv)
{
	static const char cmds[] ALIGN1 = "init\0unlock\0lock\0passwd\0status\0";
	enum { C_INIT, C_UNLOCK, C_LOCK, C_PASSWD, C_STATUS };
	char *dir, *kf, *pass;
	uint8_t id[ID_SIZE];
	int cmd, fd, st;

	if (!argv[1] || !argv[2] || (argv[3] && argv[4]))
		bb_show_usage();
	cmd = index_in_strings(cmds, argv[1]);
	if (cmd < 0)
		bb_show_usage();
	dir = xstrdup(argv[2]);
	while (strlen(dir) > 1 && last_char_is(dir, '/'))
		dir[strlen(dir) - 1] = '\0';
	kf = argv[3] ? argv[3] : xasprintf("%s.fskey", dir);
	fd = xopen(dir, O_RDONLY | O_DIRECTORY);

	switch (cmd) {
	case C_INIT: {
		struct fscrypt_policy_v2 p;

		if (access(kf, F_OK) == 0)
			bb_error_msg_and_die("%s exists", kf);
		pass = get_new_pass("FSCRYPT_PASSPHRASE");
		if (open_read_close("/dev/urandom", fk_master, KEY_SIZE) != KEY_SIZE)
			bb_simple_perror_msg_and_die("/dev/urandom");
		add_key(fd, id);
		write_keyfile(kf, pass, 1);
		memset(&p, 0, sizeof(p));
		p.version = FSCRYPT_POLICY_V2;
		p.contents_encryption_mode = FSCRYPT_MODE_AES_256_XTS;
		p.filenames_encryption_mode = FSCRYPT_MODE_AES_256_CTS;
		p.flags = FSCRYPT_POLICY_FLAGS_PAD_32;
		memcpy(p.master_key_identifier, id, ID_SIZE);
		if (ioctl(fd, FS_IOC_SET_ENCRYPTION_POLICY, &p) != 0) {
			int e = errno;
			unlink(kf);
			remove_key(fd, id);
			errno = e;
			bb_simple_perror_msg_and_die("set policy (directory must be empty, fs needs -O encrypt)");
		}
		puts("encrypted and unlocked");
		break;
	}
	case C_UNLOCK:
		dir_id(fd, id);
		if (key_status(fd, id) == FSCRYPT_KEY_STATUS_PRESENT) {
			puts("already unlocked");
			break;
		}
		pass = get_pass("FSCRYPT_PASSPHRASE", "Passphrase: ");
		unlock_with(fd, kf, pass);
		puts("unlocked");
		break;
	case C_LOCK:
		dir_id(fd, id);
		fd = release_dir(fd, dir);
		st = remove_key(fd, id);
		if (st < 0) {
			if (errno == ENOKEY) {
				puts("already locked");
				break;
			}
			bb_simple_perror_msg_and_die("remove key");
		}
		if (st & FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY)
			bb_simple_error_msg_and_die("files still in use: close them and run lock again");
		puts("locked");
		break;
	case C_PASSWD: {
		int was_locked;

		dir_id(fd, id);
		was_locked = (key_status(fd, id) != FSCRYPT_KEY_STATUS_PRESENT);
		pass = get_pass("FSCRYPT_PASSPHRASE", "Old passphrase: ");
		unlock_with(fd, kf, pass);
		pass = get_new_pass("FSCRYPT_NEWPASS");
		write_keyfile(kf, pass, 0);
		if (was_locked)
			remove_key(release_dir(fd, dir), id);
		puts("passphrase changed");
		break;
	}
	default: /* C_STATUS */
		dir_id(fd, id);
		st = key_status(fd, id);
		puts(st == FSCRYPT_KEY_STATUS_PRESENT ? "unlocked"
			: st == FSCRYPT_KEY_STATUS_INCOMPLETELY_REMOVED ? "partially locked (files in use)"
			: "locked");
		break;
	}
	memset(fk_master, 0, KEY_SIZE);
	return EXIT_SUCCESS;
}
