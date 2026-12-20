// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * redwood_bio_ctl.c -- On-device Store / Anisette / APNs / FairPlay diagnostic & config CLI.
 *
 * Manages:
 *   - anisette <local|url|off|reprovision|reprovision-store> (/private/var/hakios_sapd/anisette_url.txt)
 *   - test-anisette [url]
 *   - apns-token <status|set <hex>|clear> (/private/var/hakios_sapd/apns_token.txt)
 *   - store-compat <on|off|status> (/private/var/hakios_sapd/store_compat_all.txt)
 *   - doctor / status
 */
#if !defined(__APPLE__)
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#endif

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include "redwood_anisette_util.h"

#define RW_MOBILE_UID                   ((uid_t)501)
#define RW_MOBILE_GID                   ((gid_t)501)
#define RW_APNS_TOKEN_DIR               "/private/var/hakios_sapd"
#define RW_APNS_TOKEN_PATH              "/private/var/hakios_sapd/apns_token.txt"
#define RW_APNS_TOKEN_TMP_PATH          "/private/var/hakios_sapd/apns_token.txt.tmp"
#define RW_APNS_TOKEN_MIN_HEX           64u
#define RW_APNS_TOKEN_MAX_HEX           128u
#define RW_APNS_P12_PATH                "/private/var/hakios_sapd/apns_identity.p12"
#define RW_FPDEC_CRED_DIR               "/private/var/hakios/fairplay"

static bool
parse_http_resp(const uint8_t *buf, size_t len, int *status_out, size_t *body_len_out)
{
	if (status_out != NULL) *status_out = 0;
	if (body_len_out != NULL) *body_len_out = 0u;
	if (buf == NULL || len < 16u) return false;
	if (!(buf[0] == 'H' && buf[1] == 'T' && buf[2] == 'T' && buf[3] == 'P' && buf[4] == '/')) {
		return false;
	}

	size_t sp = 0u;
	while (sp < len && sp < 16u && buf[sp] != ' ') sp++;
	if (sp + 4u > len || buf[sp] != ' ') return false;
	uint8_t d0 = buf[sp + 1u], d1 = buf[sp + 2u], d2 = buf[sp + 3u];
	if (d0 < '0' || d0 > '9' || d1 < '0' || d1 > '9' || d2 < '0' || d2 > '9') return false;
	int code = (int)(d0 - '0') * 100 + (int)(d1 - '0') * 10 + (int)(d2 - '0');

	size_t hdr_end = 0u;
	bool found = false;
	for (size_t i = sp + 4u; i + 3u < len; i++) {
		if (buf[i] == '\r' && buf[i + 1u] == '\n' && buf[i + 2u] == '\r' && buf[i + 3u] == '\n') {
			hdr_end = i + 4u;
			found = true;
			break;
		}
	}
	if (!found) return false;

	if (status_out != NULL) *status_out = code;
	if (body_len_out != NULL) *body_len_out = len - hdr_end;
	return true;
}

static bool
probe_http_get_body(const char *url, int *http_code_out, char *body_out, size_t body_cap, size_t *body_len_out)
{
	if (http_code_out != NULL) *http_code_out = 0;
	if (body_len_out != NULL) *body_len_out = 0u;
	if (body_out != NULL && body_cap > 0u) body_out[0] = '\0';

	char host[128], path[192], port_s[16];
	uint16_t port = 0u;
	if (!rw_anisette_parse_http_endpoint(url, host, sizeof(host), &port, path, sizeof(path))) {
		return false;
	}
	snprintf(port_s, sizeof(port_s), "%u", (unsigned)port);

	struct addrinfo hints, *res = NULL;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo(host, port_s, &hints, &res) != 0 || res == NULL) {
		return false;
	}

	int sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
	if (sock < 0) {
		freeaddrinfo(res);
		return false;
	}
	bool is_loopback = (strcmp(host, "127.0.0.1") == 0 || strcmp(host, "localhost") == 0);
	struct timeval tv = { .tv_sec = is_loopback ? 16 : 2, .tv_usec = 0 };
	(void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	if (connect(sock, res->ai_addr, res->ai_addrlen) != 0) {
		close(sock);
		freeaddrinfo(res);
		return false;
	}
	freeaddrinfo(res);

	char req[512];
	int rlen = snprintf(req, sizeof(req),
	    "GET %s HTTP/1.0\r\nHost: %s:%u\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
	    path, host, (unsigned)port);
	if (rlen <= 0 || (size_t)rlen >= sizeof(req)) {
		close(sock);
		return false;
	}
	size_t sent = 0u;
	while (sent < (size_t)rlen) {
		ssize_t w = send(sock, req + sent, (size_t)rlen - sent, 0);
		if (w < 0 && errno == EINTR) continue;
		if (w <= 0) {
			close(sock);
			return false;
		}
		sent += (size_t)w;
	}

	uint8_t resp[8192];
	size_t total = 0u;
	while (total < sizeof(resp) - 1u) {
		ssize_t r = recv(sock, resp + total, sizeof(resp) - 1u - total, 0);
		if (r < 0 && errno == EINTR) continue;
		if (r <= 0) break;
		total += (size_t)r;
	}
	close(sock);
	resp[total] = '\0';

	int code = 0;
	size_t blen = 0u;
	if (!parse_http_resp(resp, total, &code, &blen)) {
		return false;
	}
	if (http_code_out != NULL) *http_code_out = code;
	if (code != 200 || blen == 0u || blen > total) {
		return false;
	}
	const char *body = (const char *)(resp + (total - blen));
	if (body_out != NULL && body_cap > 1u) {
		size_t cp = blen < body_cap - 1u ? blen : body_cap - 1u;
		memcpy(body_out, body, cp);
		body_out[cp] = '\0';
		if (body_len_out != NULL) *body_len_out = cp;
	} else if (body_len_out != NULL) {
		*body_len_out = blen;
	}
	return true;
}

static bool
probe_anisette_http(const char *url, int *http_code_out, bool *has_mid_out,
    bool *has_otp_out, bool *has_lu_out, uint64_t *rinfo_out)
{
	if (has_mid_out != NULL) *has_mid_out = false;
	if (has_otp_out != NULL) *has_otp_out = false;
	if (has_lu_out != NULL) *has_lu_out = false;
	if (rinfo_out != NULL) *rinfo_out = RW_ANISETTE_DEFAULT_RINFO;
	char body[4096];
	size_t blen = 0u;
	if (!probe_http_get_body(url, http_code_out, body, sizeof(body), &blen)) {
		return false;
	}
	return rw_anisette_check_json_body(body, blen, has_mid_out, has_otp_out, has_lu_out, rinfo_out);
}

static bool
probe_store_amd_http(const char *base_url, int *http_code_out, bool *has_mid_out, bool *has_otp_out)
{
	if (has_mid_out != NULL) *has_mid_out = false;
	if (has_otp_out != NULL) *has_otp_out = false;
	char full[384], body[4096];
	size_t blen = strlen(base_url);
	while (blen > 0u && base_url[blen - 1u] == '/') blen--;
	int n = snprintf(full, sizeof(full), "%.*s/store", (int)blen, base_url);
	if (n <= 0 || (size_t)n >= sizeof(full)) return false;
	size_t rlen = 0u;
	if (!probe_http_get_body(full, http_code_out, body, sizeof(body), &rlen)) {
		return false;
	}
	return rw_anisette_check_store_json_body(body, rlen, has_mid_out, has_otp_out);
}

static bool
probe_kbsync_http(const char *base_url, int *http_code_out, bool *has_kb_out, uint64_t *bytes_out)
{
	if (has_kb_out != NULL) *has_kb_out = false;
	if (bytes_out != NULL) *bytes_out = 0ULL;
	char full[384], body[4096];
	size_t blen = strlen(base_url);
	while (blen > 0u && base_url[blen - 1u] == '/') blen--;
	int n = snprintf(full, sizeof(full), "%.*s/kbsync?dsid=1", (int)blen, base_url);
	if (n <= 0 || (size_t)n >= sizeof(full)) return false;
	size_t rlen = 0u;
	if (!probe_http_get_body(full, http_code_out, body, sizeof(body), &rlen)) {
		return false;
	}
	return rw_anisette_check_kbsync_json_body(body, rlen, has_kb_out, bytes_out);
}

static size_t
count_fairplay_creds(void)
{
	DIR *d = opendir(RW_FPDEC_CRED_DIR);
	if (d == NULL) return 0u;
	size_t cnt = 0u;
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] == '.') continue;
		const char *dot = strrchr(de->d_name, '.');
		if (dot != NULL && strcmp(dot, ".tmp") == 0) continue;
		cnt++;
	}
	closedir(d);
	return cnt;
}

static int
cmd_status(void)
{
	char ani_raw[320] = "", ani_clean[320] = "";
	bool ani_on = false;
	int afd = open(RW_ANISETTE_URL_PATH, O_RDONLY);
	if (afd >= 0) {
		ssize_t n = read(afd, ani_raw, sizeof(ani_raw) - 1u);
		close(afd);
		if (n > 0) {
			ani_raw[n] = '\0';
			ani_on = rw_anisette_sanitize_url(ani_raw, ani_clean, sizeof(ani_clean));
		}
	}
	printf("anisette_relay: %s\n", ani_on ? ani_clean : "off");
	printf("apns_identity_p12: %s\n", access(RW_APNS_P12_PATH, R_OK) == 0 ? "present" : "absent");
	printf("fairplay_creds: %zu (%s)\n", count_fairplay_creds(), RW_FPDEC_CRED_DIR);
	return 0;
}

static int
cmd_doctor(void)
{
	int warnings = 0;

	char sf[64] = "143465-19,29 (default)";
	int sfd = open("/private/var/hakios_sapd/storefront.txt", O_RDONLY);
	if (sfd >= 0) {
		ssize_t n = read(sfd, sf, sizeof(sf) - 1u);
		close(sfd);
		if (n > 0) {
			sf[n] = '\0';
			sf[strcspn(sf, "\r\n \t")] = '\0';
		}
	}
	printf("storefront: %s\n", sf);

	char ani_raw[320] = "", ani_clean[320] = "";
	bool ani_on = false;
	int afd = open(RW_ANISETTE_URL_PATH, O_RDONLY);
	if (afd >= 0) {
		ssize_t n = read(afd, ani_raw, sizeof(ani_raw) - 1u);
		close(afd);
		if (n > 0) {
			ani_raw[n] = '\0';
			ani_on = rw_anisette_sanitize_url(ani_raw, ani_clean, sizeof(ani_clean));
		}
	}
	printf("anisette_relay: %s\n", ani_on ? ani_clean : "off (opt-in via redwood_bio_ctl anisette <url>)");
	if (ani_on && strncmp(ani_clean, "http://", 7u) == 0) {
		int ahttp = 0;
		bool amid = false, aotp = false, alu = false;
		uint64_t arinfo = 0ULL;
		bool aok = probe_anisette_http(ani_clean, &ahttp, &amid, &aotp, &alu, &arinfo);
		printf("anisette_live: %s (http=%d mid=%d otp=%d lu=%d rinfo=%llu)\n",
		    aok ? "PASS" : "FAIL", ahttp, amid ? 1 : 0, aotp ? 1 : 0, alu ? 1 : 0,
		    (unsigned long long)arinfo);
		if (!aok) warnings++;
		if (rw_anisette_is_loopback_url(ani_clean)) {
			int shttp = 0, khttp = 0;
			bool smid = false, sotp = false, has_kb = false;
			uint64_t kb_bytes = 0ULL;
			bool sok = probe_store_amd_http(ani_clean, &shttp, &smid, &sotp);
			printf("anisette_store_live: %s (http=%d amd_m=%d amd=%d)\n",
			    sok ? "PASS" : "FAIL", shttp, smid ? 1 : 0, sotp ? 1 : 0);
			if (!sok) warnings++;
			bool kok = probe_kbsync_http(ani_clean, &khttp, &has_kb, &kb_bytes);
			printf("anisette_kbsync_live: %s (http=%d bytes=%llu)\n",
			    kok ? "PASS" : "FAIL", khttp, (unsigned long long)kb_bytes);
			if (!kok) warnings++;
		}
	}

	bool anisetted_bin = (access("/usr/libexec/redwood_anisetted", X_OK) == 0);
	bool fpdec_bin = (access("/usr/libexec/redwood_fpdec", X_OK) == 0);
	bool store_dylib = (access("/usr/libexec/libidroid_store.dylib", R_OK) == 0);
	printf("store_bins: anisetted=%s fpdec=%s dylib=%s\n",
	    anisetted_bin ? "PASS" : "ABSENT",
	    fpdec_bin ? "PASS" : "ABSENT",
	    store_dylib ? "PASS" : "ABSENT");
	if (!anisetted_bin || !fpdec_bin || !store_dylib) warnings++;

	bool ic_store = false;
	int ifd = open("/usr/libexec/idroid-inject.conf", O_RDONLY);
	if (ifd >= 0) {
		char ic[4096];
		ssize_t n = read(ifd, ic, sizeof(ic) - 1u);
		close(ifd);
		if (n > 0) {
			ic[n] = '\0';
			ic_store = (strstr(ic, "libidroid_store.dylib") != NULL &&
			            strstr(ic, "itunesstored") != NULL &&
			            strstr(ic, "storekitd") != NULL &&
			            strstr(ic, "amsengagementd") != NULL &&
			            strstr(ic, "appleaccountd") != NULL &&
			            strstr(ic, "akd") != NULL &&
			            strstr(ic, "installd") != NULL);
		}
	}
	printf("inject_conf: store=%s\n", ic_store ? "OK" : "MISSING");
	if (!ic_store) warnings++;

	(void)cmd_status();
	printf("IDROID_STORE_DOCTOR_%s warnings=%d\n", warnings == 0 ? "PASS" : "WARN", warnings);
	return warnings == 0 ? 0 : 1;
}

static bool
rw_apns_normalize_hex(const char *raw, char *out, size_t cap, size_t *len_out)
{
	if (out != NULL && cap > 0u) out[0] = '\0';
	if (len_out != NULL) *len_out = 0u;
	if (raw == NULL || out == NULL || cap <= RW_APNS_TOKEN_MAX_HEX) return false;

	const char *s = raw;
	while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;

	size_t raw_len = strlen(s);
	while (raw_len > 0u &&
	       (s[raw_len - 1u] == ' ' || s[raw_len - 1u] == '\t' ||
	        s[raw_len - 1u] == '\r' || s[raw_len - 1u] == '\n')) {
		raw_len--;
	}

	if (raw_len < RW_APNS_TOKEN_MIN_HEX || raw_len > RW_APNS_TOKEN_MAX_HEX || (raw_len & 1u) != 0u) {
		return false;
	}
	if (raw_len >= cap) return false;

	for (size_t i = 0u; i < raw_len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c >= '0' && c <= '9') {
			out[i] = (char)c;
		} else if (c >= 'a' && c <= 'f') {
			out[i] = (char)c;
		} else if (c >= 'A' && c <= 'F') {
			out[i] = (char)(c - 'A' + 'a');
		} else {
			out[0] = '\0';
			return false;
		}
	}
	out[raw_len] = '\0';
	if (len_out != NULL) *len_out = raw_len;
	return true;
}

static int
cmd_apns_token(int argc, char **argv)
{
	const char *sub = (argc >= 3) ? argv[2] : "status";

	if (strcmp(sub, "status") == 0) {
		int fd = open(RW_APNS_TOKEN_PATH, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		if (fd < 0) {
			if (errno == ENOENT) {
				printf("APNS_TOKEN=absent path=%s\n", RW_APNS_TOKEN_PATH);
				return 0;
			}
			printf("APNS_TOKEN=error errno=%d path=%s\n", errno, RW_APNS_TOKEN_PATH);
			return 1;
		}
		char raw[RW_APNS_TOKEN_MAX_HEX + 32u];
		ssize_t n = read(fd, raw, sizeof(raw) - 1u);
		close(fd);
		if (n <= 0) {
			printf("APNS_TOKEN=invalid reason=empty path=%s\n", RW_APNS_TOKEN_PATH);
			return 1;
		}
		raw[n] = '\0';
		char norm[RW_APNS_TOKEN_MAX_HEX + 1u];
		size_t tlen = 0u;
		if (!rw_apns_normalize_hex(raw, norm, sizeof(norm), &tlen)) {
			memset(raw, 0, sizeof(raw));
			memset(norm, 0, sizeof(norm));
			printf("APNS_TOKEN=invalid reason=format path=%s\n", RW_APNS_TOKEN_PATH);
			return 1;
		}
		char head4[5], tail4[5];
		memcpy(head4, norm, 4u);
		head4[4] = '\0';
		memcpy(tail4, norm + (tlen - 4u), 4u);
		tail4[4] = '\0';
		memset(raw, 0, sizeof(raw));
		memset(norm, 0, sizeof(norm));
		printf("APNS_TOKEN=configured len=%zu bytes=%zu preview=%s...%s path=%s\n",
		    tlen, tlen / 2u, head4, tail4, RW_APNS_TOKEN_PATH);
		return 0;
	}

	if (strcmp(sub, "set") == 0) {
		if (argc < 4) {
			printf("Usage: redwood_bio_ctl apns-token set <64..128_even_hex>\n");
			return 2;
		}
		char norm[RW_APNS_TOKEN_MAX_HEX + 2u];
		size_t tlen = 0u;
		if (!rw_apns_normalize_hex(argv[3], norm, sizeof(norm) - 1u, &tlen)) {
			memset(norm, 0, sizeof(norm));
			printf("APNS_TOKEN_SET=fail reason=invalid_hex (expected 64..128 even hex chars)\n");
			return 2;
		}
		if (mkdir(RW_APNS_TOKEN_DIR, 0755) != 0 && errno != EEXIST) {
			memset(norm, 0, sizeof(norm));
			perror("mkdir /private/var/hakios_sapd");
			return 1;
		}
		int fd = open(RW_APNS_TOKEN_TMP_PATH, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
		if (fd < 0) {
			memset(norm, 0, sizeof(norm));
			perror("open apns_token.txt.tmp");
			return 1;
		}
		norm[tlen] = '\n';
		size_t to_write = tlen + 1u;
		ssize_t w = write(fd, norm, to_write);
		int fchmod_rc = fchmod(fd, 0644);
		if (fchown(fd, RW_MOBILE_UID, RW_MOBILE_GID) != 0) {
			/* best effort */
		}
		int fsync_rc = fsync(fd);
		int close_rc = close(fd);
		if (w != (ssize_t)to_write || fchmod_rc != 0 || fsync_rc != 0 || close_rc != 0) {
			memset(norm, 0, sizeof(norm));
			unlink(RW_APNS_TOKEN_TMP_PATH);
			printf("APNS_TOKEN_SET=fail reason=write_error\n");
			return 1;
		}
		if (rename(RW_APNS_TOKEN_TMP_PATH, RW_APNS_TOKEN_PATH) != 0) {
			memset(norm, 0, sizeof(norm));
			unlink(RW_APNS_TOKEN_TMP_PATH);
			perror("rename apns_token.txt");
			return 1;
		}
		char head4[5], tail4[5];
		memcpy(head4, norm, 4u);
		head4[4] = '\0';
		memcpy(tail4, norm + (tlen - 4u), 4u);
		tail4[4] = '\0';
		memset(norm, 0, sizeof(norm));
		printf("APNS_TOKEN_SET=ok len=%zu bytes=%zu preview=%s...%s path=%s\n",
		    tlen, tlen / 2u, head4, tail4, RW_APNS_TOKEN_PATH);
		return 0;
	}

	if (strcmp(sub, "clear") == 0) {
		if (unlink(RW_APNS_TOKEN_PATH) != 0 && errno != ENOENT) {
			perror("unlink apns_token.txt");
			return 1;
		}
		printf("APNS_TOKEN_CLEAR=ok path=%s\n", RW_APNS_TOKEN_PATH);
		return 0;
	}

	printf("Usage: redwood_bio_ctl apns-token <status|set <hex>|clear>\n");
	return 2;
}

int
main(int argc, char **argv)
{
	const char *cmd = argc >= 2 ? argv[1] : "status";
	if (strcmp(cmd, "status") == 0) {
		return cmd_status();
	}
	if (strcmp(cmd, "doctor") == 0) {
		return cmd_doctor();
	}
	if (strcmp(cmd, "anisette") == 0) {
		if (argc < 3) {
			char raw[320] = "", clean[320] = "";
			int fd = open(RW_ANISETTE_URL_PATH, O_RDONLY);
			if (fd >= 0) {
				ssize_t n = read(fd, raw, sizeof(raw) - 1u);
				close(fd);
				if (n > 0) {
					raw[n] = '\0';
					if (rw_anisette_sanitize_url(raw, clean, sizeof(clean))) {
						printf("ANISETTE_RELAY=%s\n", clean);
						return 0;
					}
				}
			}
			printf("ANISETTE_RELAY=off\n");
			return 0;
		}
		if (strcmp(argv[2], "off") == 0) {
			unlink(RW_ANISETTE_URL_PATH);
			int sh_http = 0;
			(void)probe_http_get_body("http://127.0.0.1:6969/shutdown", &sh_http, NULL, 0u, NULL);
			printf("ANISETTE_RELAY_SET=off\n");
			return 0;
		}
		if (strcmp(argv[2], "reprovision") == 0) {
			int ahttp = 0;
			bool amid = false, aotp = false, alu = false;
			uint64_t arinfo = 0ULL;
			bool aok = probe_anisette_http("http://127.0.0.1:6969/reprovision",
			    &ahttp, &amid, &aotp, &alu, &arinfo);
			printf("ANISETTE_REPROVISION_%s http=%d mid=%d otp=%d lu=%d rinfo=%llu\n",
			    aok ? "PASS" : "FAIL", ahttp, amid ? 1 : 0, aotp ? 1 : 0, alu ? 1 : 0,
			    (unsigned long long)arinfo);
			return aok ? 0 : 1;
		}
		if (strcmp(argv[2], "reprovision-store") == 0) {
			int shttp = 0;
			bool smid = false, sotp = false;
			char body[4096];
			size_t rlen = 0u;
			bool sok = probe_http_get_body("http://127.0.0.1:6969/store?reprovision=1",
			    &shttp, body, sizeof(body), &rlen) &&
			    rw_anisette_check_store_json_body(body, rlen, &smid, &sotp);
			printf("ANISETTE_REPROVISION_STORE_%s http=%d amd_m=%d amd=%d\n",
			    sok ? "PASS" : "FAIL", shttp, smid ? 1 : 0, sotp ? 1 : 0);
			return sok ? 0 : 1;
		}
		const char *url_arg = strcmp(argv[2], "local") == 0 ? "http://127.0.0.1:6969" : argv[2];
		char clean[320] = "";
		if (!rw_anisette_sanitize_url(url_arg, clean, sizeof(clean))) {
			printf("Invalid Anisette URL (use local | http://host:port | https://host/path | off | reprovision)\n");
			return 2;
		}
		(void)mkdir("/private/var/hakios_sapd", 0755);
		int fd = open(RW_ANISETTE_URL_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		if (fd < 0) {
			perror("open anisette_url.txt");
			return 3;
		}
		size_t clen = strlen(clean);
		ssize_t w1 = write(fd, clean, clen);
		ssize_t w2 = write(fd, "\n", 1);
		(void)fchmod(fd, 0644);
		if (fchown(fd, RW_MOBILE_UID, RW_MOBILE_GID) != 0) {
			/* best effort */
		}
		close(fd);
		if (w1 != (ssize_t)clen || w2 != 1) {
			return 3;
		}
		printf("ANISETTE_RELAY_SET=%s\n", clean);
		return 0;
	}
	if (strcmp(cmd, "test-anisette") == 0) {
		char url[320] = "";
		if (argc >= 3) {
			if (!rw_anisette_sanitize_url(argv[2], url, sizeof(url))) {
				printf("ANISETTE_TEST_FAIL invalid_url\n");
				return 2;
			}
		} else {
			char raw[320] = "";
			int fd = open(RW_ANISETTE_URL_PATH, O_RDONLY);
			if (fd >= 0) {
				ssize_t n = read(fd, raw, sizeof(raw) - 1u);
				close(fd);
				if (n > 0) {
					raw[n] = '\0';
					(void)rw_anisette_sanitize_url(raw, url, sizeof(url));
				}
			}
			if (url[0] == '\0') {
				printf("ANISETTE_TEST_OFF (configure via redwood_bio_ctl anisette local)\n");
				return 2;
			}
		}
		if (strncmp(url, "https://", 8u) == 0) {
			printf("ANISETTE_TEST_SKIP_HTTPS url=%s (use NSURLSession path via AuthKit)\n", url);
			return 0;
		}
		int ahttp = 0;
		bool amid = false, aotp = false, alu = false;
		uint64_t arinfo = 0ULL;
		bool aok = probe_anisette_http(url, &ahttp, &amid, &aotp, &alu, &arinfo);
		printf("ANISETTE_TEST_%s url=%s http=%d mid=%d otp=%d lu=%d rinfo=%llu\n",
		    aok ? "PASS" : "FAIL", url, ahttp, amid ? 1 : 0, aotp ? 1 : 0, alu ? 1 : 0,
		    (unsigned long long)arinfo);
		bool all_ok = aok;
		if (rw_anisette_is_loopback_url(url)) {
			int shttp = 0, khttp = 0;
			bool smid = false, sotp = false, has_kb = false;
			uint64_t kb_bytes = 0ULL;
			bool sok = probe_store_amd_http(url, &shttp, &smid, &sotp);
			printf("ANISETTE_STORE_TEST_%s http=%d amd_m=%d amd=%d\n",
			    sok ? "PASS" : "FAIL", shttp, smid ? 1 : 0, sotp ? 1 : 0);
			bool kok = probe_kbsync_http(url, &khttp, &has_kb, &kb_bytes);
			printf("ANISETTE_KBSYNC_TEST_%s http=%d bytes=%llu\n",
			    kok ? "PASS" : "FAIL", khttp, (unsigned long long)kb_bytes);
			all_ok = all_ok && sok && kok;
		}
		return all_ok ? 0 : 1;
	}
	if (strcmp(cmd, "store-compat") == 0) {
		const char *flag_dir = "/private/var/hakios_sapd";
		const char *flag_path = "/private/var/hakios_sapd/store_compat_all.txt";
		const char *tmp_path = "/private/var/hakios_sapd/store_compat_all.txt.tmp";
		const char *sub = (argc >= 3) ? argv[2] : "status";
		if (strcmp(sub, "on") == 0) {
			if (mkdir(flag_dir, 0755) != 0 && errno != EEXIST) {
				perror("mkdir /private/var/hakios_sapd");
				return 1;
			}
			int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
			if (fd < 0) {
				perror("open store_compat_all.txt.tmp");
				return 1;
			}
			if (write(fd, "1\n", 2) != 2) {
				perror("write store_compat_all.txt.tmp");
				close(fd);
				unlink(tmp_path);
				return 1;
			}
			fchmod(fd, 0644);
			close(fd);
			if (rename(tmp_path, flag_path) != 0) {
				perror("rename store_compat_all.txt");
				unlink(tmp_path);
				return 1;
			}
			printf("store-compat: on (ChipID=0x8150, high-tier capabilities)\n");
			return 0;
		}
		if (strcmp(sub, "off") == 0) {
			if (unlink(flag_path) != 0 && errno != ENOENT) {
				perror("unlink store_compat_all.txt");
				return 1;
			}
			printf("store-compat: off (using stock device-tree capabilities)\n");
			return 0;
		}
		if (strcmp(sub, "status") == 0) {
			int fd = open(flag_path, O_RDONLY);
			int on = 0;
			if (fd >= 0) {
				char buf[16];
				ssize_t n = read(fd, buf, sizeof(buf) - 1);
				close(fd);
				if (n > 0) {
					buf[n] = '\0';
					for (ssize_t i = 0; i < n; i++) {
						if (buf[i] == '1') {
							on = 1;
							break;
						}
					}
				}
			}
			printf("store-compat: %s\n", on ? "on" : "off");
			return 0;
		}
		printf("Usage: redwood_bio_ctl store-compat <on|off|status>\n");
		return 2;
	}
	if (strcmp(cmd, "apns-token") == 0) {
		return cmd_apns_token(argc, argv);
	}
	printf("Usage: redwood_bio_ctl <status|doctor|anisette|test-anisette|apns-token|store-compat>\n");
	return 2;
}
