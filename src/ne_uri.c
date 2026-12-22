/* 
   URI manipulation routines.
   Copyright (C) 1999-2025, Joe Orton <joe@manyfish.co.uk>

   This library is free software; you can redistribute it and/or
   modify it under the terms of the GNU Library General Public
   License as published by the Free Software Foundation; either
   version 2 of the License, or (at your option) any later version.
   
   This library is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
   Library General Public License for more details.

   You should have received a copy of the GNU Library General Public
   License along with this library; if not, write to the Free
   Software Foundation, Inc., 59 Temple Place - Suite 330, Boston,
   MA 02111-1307, USA

*/

#include "config.h"

#ifdef HAVE_STRING_H
#include <string.h>
#endif
#ifdef HAVE_STRINGS_H
#include <strings.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif

#include <stdio.h>

#include "ne_string.h" /* for ne_buffer */
#include "ne_alloc.h"
#include "ne_uri.h"

/* Character classes defined from URI ABNF from RFC 3986. */

#define PS (0x0001) /* "+" */
#define PC (0x0002) /* "%" */
#define DS (0x0004) /* "-" */
#define DT (0x0008) /* "." */
#define US (0x0010) /* "_" */
#define TD (0x0020) /* "~" */
#define FS (0x0040) /* "/" */
#define CL (0x0080) /* ":" */
#define AT (0x0100) /* "@" */
#define QU (0x0200) /* "?" */

#define DG (0x0400) /* DIGIT */
#define AL (0x0800) /* ALPHA, except those in AF */

#define GD (0x1000) /* gen-delims    = "#" / "[" / "]" 
                     * ... except ":", "/", "@", and "?" */

#define SD (0x2000) /* sub-delims    = "!" / "$" / "&" / "'" / "(" / ")"
                     *               / "*" / "+" / "," / ";" / "=" 
                     * ... except "+" which is PS */

#define OT (0x4000) /* others */
#define AF (0x8000) /* "A" to "F", "a" to "f" */
/* ... no remaining bits. */

/* ALL defined characters classes. */
#define URI_ALL (0xFFFF)

#define URI_ALPHA (AL | AF)
#define URI_DIGIT (DG)
/* HEXDIG, allowing either case. */
#define URI_HEXDIG (DG | AF)
#define URI_NONURI (OT)

/* unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~" */
#define URI_UNRESERVED (URI_ALPHA | DG | DS | DT | US | TD)
/* scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) */
#define URI_SCHEME (URI_ALPHA | DG | PS | DS | DT)
/* real sub-delims definition, including "+" */
#define URI_SUBDELIM (PS | SD)
/* real gen-delims definition, including ":", "/", "@" and "?" */
#define URI_GENDELIM (GD | CL | FS | AT | QU)
/* userinfo = *( unreserved / pct-encoded / sub-delims / ":" ) */
#define URI_USERINFO (URI_UNRESERVED | PC | URI_SUBDELIM | CL)
/* pchar = unreserved / pct-encoded / sub-delims / ":" / "@" */
#define URI_PCHAR (URI_UNRESERVED | PC | URI_SUBDELIM | CL | AT)
/* invented: reserved characters which are allowed in pchar */
#define URI_PCHAR_RESERVED (URI_SUBDELIM | CL | AT)
/* invented: segchar = pchar / "/" */
#define URI_SEGCHAR (URI_PCHAR | FS)
/* query = *( pchar / "/" / "?" ) */
#define URI_QUERY (URI_PCHAR | FS | QU)
/* fragment == query */
#define URI_FRAGMENT URI_QUERY

/* Used previously for the ne_path_escape() rule, or NE_PATH_NONRES
 * flag for ne_path_escapef(): */
#define URI_OLD_ESCAPE ((URI_GENDELIM & ~(FS)) | URI_SUBDELIM | OT | PC)

/* Characters which should be pct-encoded are the INVERSE of the
 * SEGCHAR class. Used now by ne_path_escape() and the NE_PATH_NONPC
 * rule. */
#define URI_ESCAPE ((URI_ALL & ~(URI_SEGCHAR)) | PC)

/* Maximum allowed port number. */
#define MAX_PORT (65535)

static const unsigned short uri_chars[256] = {
/* 0xXX    x0      x2      x4      x6      x8      xA      xC      xE     */
/*   0x */ OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT,
/*   1x */ OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT,
/*   2x */ OT, SD, OT, GD, SD, PC, SD, SD, SD, SD, SD, PS, SD, DS, DT, FS,
/*   3x */ DG, DG, DG, DG, DG, DG, DG, DG, DG, DG, CL, SD, OT, SD, OT, QU,
/*   4x */ AT, AF, AF, AF, AF, AF, AF, AL, AL, AL, AL, AL, AL, AL, AL, AL,
/*   5x */ AL, AL, AL, AL, AL, AL, AL, AL, AL, AL, AL, GD, OT, GD, OT, US,
/*   6x */ OT, AF, AF, AF, AF, AF, AF, AL, AL, AL, AL, AL, AL, AL, AL, AL,
/*   7x */ AL, AL, AL, AL, AL, AL, AL, AL, AL, AL, AL, OT, OT, OT, TD, OT,
/*   8x */ OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, 
/*   9x */ OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, 
/*   Ax */ OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, 
/*   Bx */ OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, 
/*   Cx */ OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, 
/*   Dx */ OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, 
/*   Ex */ OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, 
/*   Fx */ OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT, OT
};

#define uri_lookup(ch) (uri_chars[(unsigned char)ch])

/* Evaluates to non-zero if string at P is a valid pct-encoded
 * sequence. */
#define IS_PCT(p) ((p)[0] == '%' && (uri_lookup((p)[1]) & URI_HEXDIG) \
                   && (uri_lookup((p)[2]) & URI_HEXDIG))

/* Convert an integer in the range 0..15 to an upper-case ASCII
 * hexadecimal character. */
#define HEX2ASC_UPPER(x) ((char) ((x) > 9 ? (x) - 10 + 'A' : (x) + '0'))

char *ne_path_parent(const char *uri) 
{
    size_t len = strlen(uri);
    const char *pnt = uri + len - 1;
    /* skip trailing slash (parent of "/foo/" is "/") */
    if (pnt >= uri && *pnt == '/')
	pnt--;
    /* find previous slash */
    while (pnt > uri && *pnt != '/')
	pnt--;
    if (pnt < uri || (pnt == uri && *pnt != '/'))
	return NULL;
    return ne_strndup(uri, pnt - uri + 1);
}

int ne_path_has_trailing_slash(const char *uri) 
{
    size_t len = strlen(uri);
    return ((len > 0) &&
	    (uri[len-1] == '/'));
}

unsigned int ne_uri_defaultport(const char *scheme)
{
    /* Scheme matching is case-insensitive per RFC 3986§3.1 */
    if (ne_strcasecmp(scheme, "http") == 0)
	return 80;
    else if (ne_strcasecmp(scheme, "https") == 0)
	return 443;
    else
	return 0;
}

int ne_uri_parse(const char *uri, ne_uri *parsed)
{
    const char *p, *s;

    memset(parsed, 0, sizeof *parsed);

    p = s = uri;

    /* => s = p = URI-reference */

    if (uri_lookup(*p) & URI_ALPHA) {
        while (uri_lookup(*p) & URI_SCHEME)
            p++;
        
        if (*p == ':') {
            parsed->scheme = ne_strndup(uri, p - s);
            s = p + 1;
        }
    }

    /* => s = heir-part, or s = relative-part */

    if (s[0] == '/' && s[1] == '/') {
        const char *pa;

        /* => s = "//" authority path-abempty (from expansion of
         * either heir-part of relative-part)  */
        
        /* authority = [ userinfo "@" ] host [ ":" port ] */

        s = pa = s + 2; /* => s = authority */

        while (*pa != '/' && *pa != '?' && *pa != '#' && *pa != '\0')
            pa++;
        /* => pa = path-abempty */
        
        p = s;
        while (p < pa && uri_lookup(*p) & URI_USERINFO)
            p++;

        if (*p == '@') {
            parsed->userinfo = ne_strndup(s, p - s);
            s = p + 1;
        }
        /* => s = host */

        if (s[0] == '[') {
            p = s + 1;

            /* This allows any characters in IP-literal which is too
             * broad, however e.g. zone identifiers per RFC 6874 are
             * allowed through. */
            while (*p != ']' && p < pa)
                p++;

            if (p == pa || (p + 1 != pa && p[1] != ':')) {
                /* Ill-formed IP-literal. */
                return -1;
            }

            p++; /* => p = [ ':' port ] */
        } else {
            /* Find any colon before reaching path-abempty. */
            p = s;
            while (*p != ':' && p < pa)
                p++;
        }
        /* => p = [ ":" port ] */

        parsed->host = ne_strndup(s, p - s);

        /* Iff p and pa (=> path-abempty) differ, the optional port
         * section is present and parsed here: */
        if (p != pa) {
            unsigned int port = 0;

            if (*p++ != ':') return -1;

            /* => p = port */

            /* port = *DIGIT
             *
             * Note: port can be the empty string, in which case now:
             * p == pa and port is parsed as 0, as desired. */
            while (p < pa && port <= MAX_PORT && (uri_lookup(*p) & URI_DIGIT) != 0)
                port = 10*port + *p++-'0';

            /* If p did not reach pa there was some non-digit present
             * or the integer was too large, so fail. */
            if (p != pa || port > MAX_PORT) return -1;

            parsed->port = port;
        }
        
        s = pa; /* Next, parse path-abempty */
    }

    /* => s = path-abempty / path-absolute / path-rootless
     *      / path-empty / path-noscheme */

    p = s;

    while (uri_lookup(*p) & URI_SEGCHAR)
        p++;

    /* => p = [ "?" query ] [ "#" fragment ] */

    if (p != s || parsed->host == NULL)
        parsed->path = ne_strndup(s, p - s);
    else
        parsed->path = ne_strdup("/");  /* FIXME: scheme-specific. */

    if (*p != '\0') {
        s = p++;

        while (uri_lookup(*p) & URI_QUERY)
            p++;

        /* => p = [ "#" fragment ] */
        /* => s = [ "?" query ] [ "#" fragment ] */

        if (*s == '?') {
            parsed->query = ne_strndup(s + 1, p - s - 1);
            
            if (*p != '\0') {
                s = p++;

                while (uri_lookup(*p) & URI_FRAGMENT)
                    p++;
            }
        }

        /* => p now points to the next character after the
         * URI-reference; which should be the NUL byte. */

        if (*s == '#') {
            parsed->fragment = ne_strndup(s + 1, p - s - 1);
        }
        else if (*p || *s != '?') {
            return -1;
        }
    }
    
    return 0;
}

/* This function directly implements the "Merge Paths" algorithm
 * described in RFC 3986 section 5.2.3. */
static char *merge_paths(const ne_uri *base, const char *path)
{
    const char *p;

    if (base->host && base->path[0] == '\0') {
        return ne_concat("/", path, NULL);
    }
    
    p = strrchr(base->path, '/');
    if (p == NULL) {
        return ne_strdup(path);
    } else {
        size_t len = p - base->path + 1;
        char *ret = ne_malloc(strlen(path) + len + 1);

        memcpy(ret, base->path, len);
        memcpy(ret + len, path, strlen(path) + 1);
        return ret;
    }
}

/* This function directly implements the "Remove Dot Segments"
 * algorithm described in RFC 3986 section 5.2.4. The path may be
 * untrusted, so this must run in linear time: 'end' tracks the end of
 * the output buffer to avoid searching for it. */
static char *remove_dot_segments(const char *path)
{
    char *in, *inc, *out, *end;

    inc = in = ne_strdup(path);
    end = out = ne_malloc(strlen(path) + 1);

    while (in[0]) {
        /* case 2.A: */
        if (strncmp(in, "./", 2) == 0) {
            in += 2;
        }
        else if (strncmp(in, "../", 3) == 0) {
            in += 3;
        }

        /* case 2.B: */
        else if (strncmp(in, "/./", 3) == 0) {
            in += 2;
        }
        else if (strcmp(in, "/.") == 0) {
            in[1] = '\0';
        }

        /* case 2.C: */
        else if (strncmp(in, "/../", 4) == 0 || strcmp(in, "/..") == 0) {
            /* Make the next character in the input buffer a "/": */
            if (in[3] == '\0') {
                /* terminating "/.." case */
                in += 2;
                in[0] = '/';
            }
            else {
                /* "/../" prefix case */
                in += 3;
            }

            /* Trim the last component from the output buffer, or
             * empty it. */
            while (end > out) {
                if (*--end == '/') break;
            }
        }

        /* case 2.D: */
        else if (strcmp(in, ".") == 0 || strcmp(in, "..") == 0) {
            in[0] = '\0';
        }

        /* case 2.E */
        else {
            char *p;

            /* Search for the *second* "/" if the leading character is
             * already "/": */
            p = strchr(in + (in[0] == '/'), '/');
            /* Otherwise, copy the whole string */
            if (p == NULL) p = strchr(in, '\0');

            memcpy(end, in, p - in);
            end += p - in;
            in = p;
        }
    }

    *end = '\0';
    ne_free(inc);

    return out;
}

/* Copy authority components from 'src' to 'dest' if defined. */
static void copy_authority(ne_uri *dest, const ne_uri *src)
{
    if (src->host) dest->host = ne_strdup(src->host);
    dest->port = src->port;
    if (src->userinfo) dest->userinfo = ne_strdup(src->userinfo);
}

/* This function directly implements the "Transform References"
 * algorithm described in RFC 3986 section 5.2.2. */
ne_uri *ne_uri_resolve(const ne_uri *base, const ne_uri *relative,
                       ne_uri *target)
{
    memset(target, 0, sizeof *target);

    if (relative->scheme) {
        target->scheme = ne_strdup(relative->scheme);
        copy_authority(target, relative);
        target->path = remove_dot_segments(relative->path);
        if (relative->query) target->query = ne_strdup(relative->query);
    } else {
        if (relative->host) {
            copy_authority(target, relative);
            target->path = remove_dot_segments(relative->path);
            if (relative->query) target->query = ne_strdup(relative->query);
        } else {
            if (relative->path[0] == '\0') {
                target->path = ne_strdup(base->path);
                if (relative->query) {
                    target->query = ne_strdup(relative->query);
                } else if (base->query) {
                    target->query = ne_strdup(base->query);
                }
            } else {
                if (relative->path[0] == '/') {
                    target->path = remove_dot_segments(relative->path);
                } else {
                    char *merged = merge_paths(base, relative->path);
                    target->path = remove_dot_segments(merged);
                    ne_free(merged);
                }
                if (relative->query) target->query = ne_strdup(relative->query);
            }
            copy_authority(target, base);
        }
        if (base->scheme) target->scheme = ne_strdup(base->scheme);
    }
    
    if (relative->fragment) target->fragment = ne_strdup(relative->fragment);

    return target;
}

ne_uri *ne_uri_copy(ne_uri *dest, const ne_uri *src)
{
    memset(dest, 0, sizeof *dest);

    if (src->scheme) dest->scheme = ne_strdup(src->scheme);
    copy_authority(dest, src);
    if (src->path) dest->path = ne_strdup(src->path);
    if (src->query) dest->query = ne_strdup(src->query);
    if (src->fragment) dest->fragment = ne_strdup(src->fragment);

    return dest;
}

/* Returns non-zero if string has no invalid pct-encoding. */
static int valid_pct(const char *str)
{
    for (; *str; str++)
        if (*str == '%' && !IS_PCT(str)) return 0;

    return 1;
}

/* Returns a normalized copy of URI component 'in'. Any pct-encoded
 * character with a class matching 'decode' is decoded; if 'flags' has
 * NE_URI_NORM_CASE set, the hex digits of other pct-encoded sequences
 * are converted to upper-case. If 'lower' is non-zero, all characters
 * outside pct-encoded sequences are converted to lower-case.
 *
 * If the component has any invalid pct-encoding, all sequences are
 * left unchanged; e.g. decoding "%%37e" to "%7e" must be avoided. */
static char *normalize_pct(const char *in, unsigned int decode,
                           unsigned int flags, int lower)
{
    const char *p;
    char *ret = ne_malloc(strlen(in) + 1), *out = ret;
    int valid = valid_pct(in);

    for (p = in; *p; p++) {
        if (valid && IS_PCT(p)) {
            unsigned char ch = NE_ASC2HEX(p[1]) << 4 | NE_ASC2HEX(p[2]);

            if (uri_lookup(ch) & decode) {
                *out++ = lower ? ne_tolower(ch) : ch;
            }
            else {
                *out++ = '%';
                if (flags & NE_URI_NORM_CASE) {
                    *out++ = HEX2ASC_UPPER(ch >> 4);
                    *out++ = HEX2ASC_UPPER(ch & 0x0f);
                }
                else {
                    *out++ = p[1];
                    *out++ = p[2];
                }
            }
            p += 2;
        }
        else {
            *out++ = lower ? ne_tolower(*p) : *p;
        }
    }

    *out = '\0';
    return ret;
}

/* Returns normalized copy of host. */
static char *normalize_host(const char *host, unsigned int decode,
                            unsigned int flags)
{
    if (host[0] == '[') {
        /* For an IP-literal, leave alone any zone identifier, which
         * can be case-sensitive and follows a literal "%". */
        char *ret = ne_strdup(host), *p;

        if (flags & NE_URI_NORM_CASE)
            for (p = ret; *p && *p != '%'; p++)
                *p = ne_tolower(*p);

        return ret;
    }

    return normalize_pct(host, decode, flags, flags & NE_URI_NORM_CASE);
}

ne_uri *ne_uri_normalize(ne_uri *dest, const ne_uri *src,
                         unsigned int flags)
{
    unsigned int decode = (flags & NE_URI_NORM_PCT) ? URI_UNRESERVED : 0;
    unsigned int defport = src->scheme ? ne_uri_defaultport(src->scheme) : 0;

    memset(dest, 0, sizeof *dest);

    if (src->scheme) {
        dest->scheme = ne_strdup(src->scheme);
        if (flags & NE_URI_NORM_CASE) ne_strlower(dest->scheme);
    }

    if (src->host) dest->host = normalize_host(src->host, decode, flags);
    if (src->userinfo)
        dest->userinfo = normalize_pct(src->userinfo, decode, flags, 0);
    if (src->query)
        dest->query = normalize_pct(src->query, decode, flags, 0);
    if (src->fragment)
        dest->fragment = normalize_pct(src->fragment, decode, flags, 0);

    dest->port = src->port;
    if ((flags & NE_URI_NORM_SCHEME) && dest->port == defport)
        dest->port = 0;

    if (src->path) {
        unsigned int pdecode = decode;

        if (flags & NE_URI_NORM_PCHAR) pdecode |= URI_PCHAR_RESERVED;

        /* Encoded dot segments must be recognized as such, or a
         * following ".." could remove the wrong segment. */
        if (flags & NE_URI_NORM_DOTS) pdecode |= DT;

        /* For a relative path, a ":" in the first segment could be
         * taken as the end of a scheme, so it must remain encoded. If
         * it is already present, nothing can be decoded; otherwise
         * "%41b:c", which has no scheme, would become "Ab:c". */
        if (!src->scheme && !src->host && src->path[0] != '/') {
            pdecode &= ~CL;
            if (src->path[strcspn(src->path, ":/")] == ':')
                pdecode = 0;
        }

        dest->path = normalize_pct(src->path, pdecode, flags, 0);

        /* If the path has invalid pct-encoding, removing the segment
         * containing it could make the rest of the path valid, and
         * normalizing again would then give a different result. */
        if ((flags & NE_URI_NORM_DOTS) && valid_pct(src->path)
            && (src->scheme || src->host || src->path[0] == '/')) {
            char *path = remove_dot_segments(dest->path);

            /* Without a host, a path with a leading "//" would be
             * taken as an authority, so the dots must be kept. */
            if (!src->host && strncmp(path, "//", 2) == 0) {
                ne_free(path);
            }
            else {
                ne_free(dest->path);
                dest->path = path;
            }
        }

        if ((flags & NE_URI_NORM_SCHEME) && defport && src->host
            && dest->path[0] == '\0') {
            ne_free(dest->path);
            dest->path = ne_strdup("/");
        }
    }

    return dest;
}

void ne_uri_free(ne_uri *u)
{
    if (u->host) ne_free(u->host);
    if (u->path) ne_free(u->path);
    if (u->scheme) ne_free(u->scheme);
    if (u->userinfo) ne_free(u->userinfo);
    if (u->fragment) ne_free(u->fragment);
    if (u->query) ne_free(u->query);
    memset(u, 0, sizeof *u);
}

char *ne_path_unescape(const char *uri)
{
    const char *pnt;
    char *ret, *retpos, buf[5] = { "0x00" };
    retpos = ret = ne_malloc(strlen(uri) + 1);
    for (pnt = uri; *pnt != '\0'; pnt++) {
        if (*pnt == '%') {
            if (!IS_PCT(pnt)) {
                /* Invalid URI */
                ne_free(ret);
                return NULL;
            }
            buf[2] = *++pnt; buf[3] = *++pnt; /* bit faster than memcpy */
            *retpos++ = (char)strtol(buf, NULL, 16);
        }
        else {
            *retpos++ = *pnt;
        }
    }
    *retpos = '\0';
    return ret;
}

/* CH must be an unsigned char; evaluates to 1 if CH should be
 * percent-encoded (note !!x == x ? 1 : 0). */
#define path_escape_ch(ch, mask) (!!(uri_lookup(ch) & (mask)))

char *ne_path_escape(const char *path)
{
    return ne_path_escapef(path, NE_PATH_NONPC);
}

char *ne_path_escapef(const char *path, unsigned int flags)
{
    const unsigned char *pnt;
    char *ret, *p;
    size_t count = 0;
    unsigned short mask = 0;

    if (flags & NE_PATH_NONRES) mask |= URI_OLD_ESCAPE;
    if (flags & NE_PATH_NONURI) mask |= URI_NONURI;
    if (flags & NE_PATH_NONPC) mask |= URI_ESCAPE;

    for (pnt = (const unsigned char *)path; *pnt != '\0'; pnt++) {
        count += path_escape_ch(*pnt, mask);
    }

    if (count == 0) {
	return ne_strdup(path);
    }

    p = ret = ne_malloc(strlen(path) + 2 * count + 1);
    for (pnt = (const unsigned char *)path; *pnt != '\0'; pnt++) {
	if (path_escape_ch(*pnt, mask)) {
	    /* Escape it - %<hex><hex> */
	    ne_snprintf(p, 4, "%%%02x", (unsigned char) *pnt);
	    p += 3;
	} else {
	    *p++ = *pnt;
	}
    }
    *p = '\0';
    return ret;
}

#undef path_escape_ch

#define CMPWITH(field, func)                    \
    do {                                        \
        if (u1->field) {                        \
            if (!u2->field) return -1;          \
            n = func(u1->field, u2->field);     \
            if (n) return n;                    \
        } else if (u2->field) {                 \
            return 1;                           \
        }                                       \
    } while (0)

#define CMP(field) CMPWITH(field, strcmp)
#define CASECMP(field) CMPWITH(field, ne_strcasecmp)

/* Compare u1 and u2 without normalization except for case. */
static int compare_uris(const ne_uri *u1, const ne_uri *u2)
{
    int n;
    
    CMP(path);
    CASECMP(host);
    CASECMP(scheme);
    CMP(query);
    CMP(fragment);
    CMP(userinfo);

    return u2->port - u1->port;
}

#undef CMP
#undef CASECMP
#undef CMPWITH

/* As specified by RFC 9110, section 4.2.3. */
int ne_uri_cmp(const ne_uri *u1, const ne_uri *u2)
{
    ne_uri n1, n2;
    int ret;

    /* Avoid normalizing if the URIs already match. */
    if (compare_uris(u1, u2) == 0) return 0;

    ne_uri_normalize(&n1, u1, NE_URI_NORM_RFC);
    ne_uri_normalize(&n2, u2, NE_URI_NORM_RFC);

    ret = compare_uris(&n1, &n2);

    ne_uri_free(&n1);
    ne_uri_free(&n2);

    return ret;
}

/* Returns copy of path normalized for comparison. */
static char *normalize_path(const char *path)
{
    return normalize_pct(path, URI_UNRESERVED | URI_PCHAR_RESERVED,
                         NE_URI_NORM_CASE, 0);
}

/* Compare normalized paths, ignoring any trailing slash. */
static int compare_paths(const char *a, const char *b)
{
    int ret = strcmp(a, b);
    if (ret) {
        /* This logic says: "If the lengths of the two URIs differ by
         * exactly one, and the LONGER of the two URIs has a trailing
         * slash and the SHORTER one DOESN'T, then..." */
        int traila = ne_path_has_trailing_slash(a),
            trailb = ne_path_has_trailing_slash(b);
        size_t lena = strlen(a), lenb = strlen(b);
        if ((traila && !trailb && lena == lenb + 1)
            || (trailb && !traila && lenb == lena + 1)) {
            /* Compare them, ignoring the trailing slash on the longer
             * URI */
            if (strncmp(a, b, lena < lenb ? lena : lenb) == 0)
                ret = 0;
        }
    }
    return ret;
}

int ne_path_compare(const char *a, const char *b)
{
    char *na, *nb;
    int ret;

    /* Only pct-encoded sequences are changed by normalization. */
    if (strchr(a, '%') == NULL && strchr(b, '%') == NULL)
        return compare_paths(a, b);

    na = normalize_path(a);
    nb = normalize_path(b);

    ret = compare_paths(na, nb);

    ne_free(na);
    ne_free(nb);

    return ret;
}

char *ne_uri_unparse(const ne_uri *uri)
{
    ne_buffer *buf = ne_buffer_create();

    if (uri->scheme) {
        ne_buffer_concat(buf, uri->scheme, ":", NULL);
    }

    if (uri->host) {
        ne_buffer_czappend(buf, "//");
        if (uri->userinfo) {
            ne_buffer_concat(buf, uri->userinfo, "@", NULL);
        }
        ne_buffer_zappend(buf, uri->host);
        
        if (uri->port > 0
            && (!uri->scheme 
                || ne_uri_defaultport(uri->scheme) != uri->port)) {
            ne_buffer_snprintf(buf, 20, ":%d", uri->port);
        }
    }

    ne_buffer_zappend(buf, uri->path);

    if (uri->query) {
        ne_buffer_concat(buf, "?", uri->query, NULL);
    }
    
    if (uri->fragment) {
        ne_buffer_concat(buf, "#", uri->fragment, NULL);
    }

    return ne_buffer_finish(buf);
}

/* Give it a path segment, it returns non-zero if child is 
 * a child of parent. */
int ne_path_childof(const char *parent, const char *child)
{
    /* Normalize first since the lengths are compared. */
    char *np = normalize_path(parent), *root = normalize_path(child);
    size_t plen = strlen(np);
    int ret;

    if (plen >= strlen(root)) {
        ret = 0;
    }
    else if (!ne_path_has_trailing_slash(np) && root[plen] != '/') {
        /* The parent ends within a path segment of the child, for
         * example "/a" and "/ab". */
        ret = 0;
    }
    else {
        /* root is the first of child, equal to length of parent */
        root[plen] = '\0';
        ret = (compare_paths(np, root) == 0);
    }

    ne_free(np);
    ne_free(root);
    return ret;
}
