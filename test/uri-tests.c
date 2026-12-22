/* 
   URI handling tests
   Copyright (C) 2001-2006, Joe Orton <joe@manyfish.co.uk>

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 2 of the License, or
   (at your option) any later version.
  
   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.
  
   You should have received a copy of the GNU General Public License
   along with this program; if not, write to the Free Software
   Foundation, Inc., 675 Mass Ave, Cambridge, MA 02139, USA.

*/

#include "config.h"

#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif

#include <time.h>

#include "ne_uri.h"
#include "ne_alloc.h"
#include "ne_string.h"

#include "tests.h"

static int simple(void)
{
    ne_uri p = {0};
    ON(ne_uri_parse("http://www.webdav.org/foo", &p));
    ON(strcmp(p.host, "www.webdav.org"));
    ON(strcmp(p.path, "/foo"));
    ON(strcmp(p.scheme, "http"));
    ON(p.port);
    ON(p.userinfo != NULL);
    ne_uri_free(&p);
    return 0;
}

static int simple_ssl(void)
{
    ne_uri p = {0};
    ON(ne_uri_parse("https://webdav.org/", &p));
    ON(strcmp(p.scheme, "https"));
    ON(p.port);
    ne_uri_free(&p);
    return OK;
}

static int no_path(void)
{
    ne_uri p = {0};
    ON(ne_uri_parse("https://webdav.org", &p));
    ON(strcmp(p.path, "/"));
    ne_uri_free(&p);
    return OK;
}

static int escapes(void)
{
    static const struct {
        const char *plain, *escaped;
        unsigned int flags;
    } paths[] = {
        { "/foo%", "/foo%25", 0 },
        { "/foo bar", "/foo%20bar", 0, },
        { "/foo_bar", "/foo_bar", 0 },
        { "/foobar", "/foobar", 0 },
        { "/a\xb9\xb2\xb3\xbc\xbd/", "/a%b9%b2%b3%bc%bd/", 0 },
        { "/foo%20\xb9\xb2\xb3\xbc\xbd/", "/foo%20%b9%b2%b3%bc%bd/", NE_PATH_NONURI },
        { "/foo bar/", "/foo%20bar/", NE_PATH_NONURI },
        { "/foo:bar", "/foo:bar", NE_PATH_NONPC },
        { "/a#b:2", "/a%23b:2", NE_PATH_NONPC },
        { "/a#b:2", "/a%23b:2", 0 },
        { "/a?b:c$d", "/a%3fb:c$d", NE_PATH_NONPC },
        { NULL, NULL}
    };
    size_t n;

    for (n = 0; paths[n].plain; n++) {
        char *esc;

        if (paths[n].flags)
            esc = ne_path_escapef(paths[n].plain, paths[n].flags);
        else
            esc = ne_path_escape(paths[n].plain);

        ONCMP(paths[n].escaped, esc, paths[n].plain, "escaped form");

        if (!paths[n].flags) {
            char *un = ne_path_unescape(esc);

            ONCMP(paths[n].plain, un, paths[n].plain, "unescape");
            ne_free(un);
        }

        ne_free(esc);
    }

    ONN("unescape accepted invalid URI", 
        ne_path_unescape("/foo%zzbar") != NULL);
    ONN("unescape accepted invalid URI", 
        ne_path_unescape("/foo%1zbar") != NULL);

    return OK;
}    

static int parents(void)
{
    static const struct {
	const char *path, *parent;
    } ps[] = {
	{ "/a/b/c", "/a/b/" },
	{ "/a/b/c/", "/a/b/" },
	{ "/alpha/beta", "/alpha/" },
	{ "/foo", "/" },
	{ "norman", NULL },
	{ "/", NULL },
	{ "", NULL },
	{ NULL, NULL }
    };
    int n;
    
    for (n = 0; ps[n].path != NULL; n++) {
	char *p = ne_path_parent(ps[n].path);
	if (ps[n].parent == NULL) {
	    ONV(p != NULL, ("parent of `%s' was `%s' not NULL", 
			    ps[n].path, p));
	} else {
	    ONV(p == NULL, ("parent of `%s' was NULL", ps[n].path));
	    ONV(strcmp(p, ps[n].parent),
		("parent of `%s' was `%s' not `%s'",
		 ps[n].path, p, ps[n].parent));
	    ne_free(p);
	}
    }

    return OK;
}

static int compares(void)
{
    const char *alpha = "/alpha";

    ON(ne_path_compare("/a", "/a/") != 0);
    ON(ne_path_compare("/a/", "/a") != 0);
    ON(ne_path_compare("/ab", "/a/") == 0);
    ON(ne_path_compare("/a/", "/ab") == 0);
    ON(ne_path_compare("/a/", "/a/") != 0);
    ON(ne_path_compare("/alpha/", "/beta/") == 0);
    ON(ne_path_compare("/alpha", "/b") == 0);
    ON(ne_path_compare("/alpha/", "/alphash") == 0);
    ON(ne_path_compare("/fish/", "/food") == 0);
    ON(ne_path_compare(alpha, alpha) != 0);
    ON(ne_path_compare("/a/b/c/d", "/a/b/c/") == 0);

    /* Paths are case-sensitive. */
    ON(ne_path_compare("/Foo", "/foo") == 0);
    ON(ne_path_compare("/foo/", "/Foo") == 0);
    ON(ne_path_compare("/Foo", "/foo/") == 0);
    ON(ne_path_compare("/%46oo", "/foo") == 0);

    /* Percent-encoding differences, see issues #176 and #181. */
    ON(ne_path_compare("/aa%27s%20b/", "/aa's%20b/") != 0);
    ON(ne_path_compare("/aa's%20b", "/aa%27s%20b/") != 0);
    ON(ne_path_compare("/a%23b%3a2", "/a%23b:2") != 0);
    ON(ne_path_compare("/%7Ea", "/~a") != 0);
    ON(ne_path_compare("/a%2fb", "/a%2Fb") != 0);
    ON(ne_path_compare("/a%2Fb", "/a/b") == 0);
    ON(ne_path_compare("/a%2F", "/a") == 0);
    ON(ne_path_compare("/a%3Fb", "/a?b") == 0);
    ON(ne_path_compare("/a%2527b", "/a%27b") == 0);
    ON(ne_path_compare("/a%", "/a") == 0);
    return OK;
}

static int cmp(void)
{
    static const struct {
        const char *left, *right;
    } eq[] = {
        { "http://example.com/alpha", "http://example.com/alpha" },
        { "//example.com/alpha", "//example.com/alpha" },
        { "http://example.com/alpha#foo", "http://example.com/alpha#foo" },
        { "http://example.com/alpha?bar", "http://example.com/alpha?bar" },
        { "http://jim@example.com/alpha", "http://jim@example.com/alpha" },
        { "HTTP://example.com/alpha", "http://example.com/alpha" },
        { "http://example.com/", "http://example.com" },
        { "http://Example.Com/", "http://example.com" },
        { "http://example.com:80/", "http://example.com/" },
        { "https://example.com:443/", "https://example.com" },
        { "http://example.com/%7Ealpha", "http://example.com/~alpha" },
        { "http://example.com/a%2fb", "http://example.com/a%2Fb" },
        { "http://example.com/a/%2E%2e/b", "http://example.com/b" },
        { "http://%65xample.com/?%61", "http://example.com/?a" },
        { "http://[fe80::1%25eth0]/", "http://[FE80::1%25eth0]/" },
        { NULL, NULL}
    }, diff[] = {
        { "http://example.com/alpha", "http://example.com/beta" },
        { "http://example.com/alpha", "https://example.com/alpha" },
        { "http://example.com/alpha", "http://www.example.com/alpha" },
        { "http://example.com:443/alpha", "http://example.com:8080/alpha" },
        { "http://example.com/alpha", "http://jim@example.com/alpha" },
        { "http://bob@example.com/alpha", "http://jim@example.com/alpha" },
        { "http://example.com/alpha", "http://example.com/alpha?fish" },
        { "http://example.com/alpha?fish", "http://example.com/alpha?food" },
        { "http://example.com/alpha", "http://example.com/alpha#foo" },
        { "http://example.com/alpha#bar", "http://example.com/alpha#foo" },
        { "http://example.com/alpha", "//example.com/alpha" },
        { "http://example.com/alpha", "///alpha" },
        { "http://example.com:443/", "http://example.com/" },
        { "http://example.com/a%2Fb", "http://example.com/a/b" },
        { "http://example.com/a%27b", "http://example.com/a'b" },
        { "http://example.com/?a%26b", "http://example.com/?a&b" },
        { "http://example.com/%257E", "http://example.com/%7E" },
        { "//example.com:80/", "//example.com/" },
        { "../alpha", "alpha" },
        { NULL, NULL}
    };
    size_t n;

    for (n = 0; eq[n].left; n++) {
        ne_uri alpha, beta;
        int r1, r2;

        ONV(ne_uri_parse(eq[n].left, &alpha),
            ("could not parse left URI '%s'", eq[n].left));

        ONV(ne_uri_parse(eq[n].right, &beta),
            ("could not parse right URI '%s'", eq[n].right));

        r1 = ne_uri_cmp(&alpha, &beta); 
        r2 = ne_uri_cmp(&beta, &alpha); 

        ONV(r1 != 0,
            ("cmp('%s', '%s') = %d not zero",
             eq[n].left, eq[n].right, r1));

        ONV(r2 != 0,
            ("cmp('%s', '%s') = %d not zero",
             eq[n].right, eq[n].left, r2));

        ne_uri_free(&alpha);
        ne_uri_free(&beta);
    }

    for (n = 0; diff[n].left; n++) {
        ne_uri alpha, beta;
        int r1, r2;

        ONV(ne_uri_parse(diff[n].left, &alpha),
            ("could not parse left URI '%s'", diff[n].left));

        ONV(ne_uri_parse(diff[n].right, &beta),
            ("could not parse right URI '%s'", diff[n].right));

        r1 = ne_uri_cmp(&alpha, &beta); 
        r2 = ne_uri_cmp(&beta, &alpha); 

        ONV(r1 == 0,
            ("'%s' and '%s' did not compare as different",
             diff[n].left, diff[n].right));

        ONV(((r1 > 0) != (r2 < 0) || (r1 < 0) != (r2 > 0)),
            ("'%s' and '%s' did not compare reflexively (%d vs %d)",
             diff[n].left, diff[n].right, r1, r2));

        ne_uri_free(&alpha);
        ne_uri_free(&beta);
    }

    return OK;
}

static int children(void)
{
    ON(ne_path_childof("/a", "/a/b") == 0);
    ON(ne_path_childof("/a/", "/a/b") == 0);
    ON(ne_path_childof("/aa/b/c", "/a/b/c/d/e") != 0);
    ON(ne_path_childof("////", "/a") != 0);
    ON(ne_path_childof("/a%27b/", "/a'b/c") == 0);
    ON(ne_path_childof("/a'b/", "/a%27b/c") == 0);
    ON(ne_path_childof("/a%27b/", "/a'b/") != 0);
    ON(ne_path_childof("/a'b/", "/a%27b/") != 0);
    ON(ne_path_childof("/a/", "/a%2Fb") != 0);
    ON(ne_path_childof("/", "/a") == 0);
    ON(ne_path_childof("/a/b", "/a/b/c/d") == 0);
    ON(ne_path_childof("/A", "/a/b") != 0);
    /* The parent must match complete path segments. */
    ON(ne_path_childof("/a", "/ab") != 0);
    ON(ne_path_childof("/a", "/ab/c") != 0);
    ON(ne_path_childof("/a/b", "/a/bc/") != 0);
    ON(ne_path_childof("/a", "/a%2Fb") != 0);
    ON(ne_path_childof("/a", "/a%27b") != 0);
    return OK;
}

static int slash(void)
{
    ON(ne_path_has_trailing_slash("/a/") == 0);
    ON(ne_path_has_trailing_slash("/a") != 0);
    {
	/* check the uri == "" case. */
	char *foo = "/";
	ON(ne_path_has_trailing_slash(&foo[1]));
    }
    return OK;
}

static int default_port(void)
{
    ONN("default http: port incorrect", ne_uri_defaultport("http") != 80);
    ONN("default https: port incorrect", ne_uri_defaultport("https") != 443);
    ONN("unspecified scheme: port incorrect", ne_uri_defaultport("ldap") != 0);
    return OK;
}

static int parse(void)
{
    static const struct test_uri {
	const char *uri, *scheme, *host;
	unsigned int port;
	const char *path, *userinfo, *query, *fragment;
    } uritests[] = {
        { "http://webdav.org/norman", "http", "webdav.org", 0, "/norman", NULL, NULL, NULL },
        { "http://webdav.org:/norman", "http", "webdav.org", 0, "/norman", NULL, NULL, NULL },
        { "https://webdav.org/foo", "https", "webdav.org", 0, "/foo", NULL, NULL, NULL },
        { "http://webdav.org:8080/bar", "http", "webdav.org", 8080, "/bar", NULL, NULL, NULL },
        { "http://a/b", "http", "a", 0, "/b", NULL, NULL, NULL },
        { "http://webdav.org/bar:fish", "http", "webdav.org", 0, "/bar:fish", NULL, NULL, NULL },
        { "http://webdav.org", "http", "webdav.org", 0, "/", NULL, NULL, NULL },
        { "http://webdav.org/fish@food", "http", "webdav.org", 0, "/fish@food", NULL, NULL, NULL },

        /* query/fragments */
        { "http://foo/bar?alpha", "http", "foo", 0, "/bar", NULL, "alpha", NULL },
        { "http://foo/bar?alpha#beta", "http", "foo", 0, "/bar", NULL, "alpha", "beta" },
        { "http://foo/bar#alpha?beta", "http", "foo", 0, "/bar", NULL, NULL, "alpha?beta" },
        { "http://foo/bar#beta", "http", "foo", 0, "/bar", NULL, NULL, "beta" },
        { "http://foo/bar?#beta", "http", "foo", 0, "/bar", NULL, "", "beta" },
        { "http://foo/bar?alpha?beta", "http", "foo", 0, "/bar", NULL, "alpha?beta", NULL },
        { "http://foo?alpha", "http", "foo", 0, "/", NULL, "alpha", NULL },
        { "http://foo#beta", "http", "foo", 0, "/", NULL, NULL, "beta" },

        /* Examples from RFC3986§1.1.2: */
        { "ftp://ftp.is.co.za/rfc/rfc1808.txt", "ftp", "ftp.is.co.za", 0, "/rfc/rfc1808.txt", NULL, NULL, NULL },
        { "http://www.ietf.org/rfc/rfc2396.txt", "http", "www.ietf.org", 0, "/rfc/rfc2396.txt", NULL, NULL, NULL },
        { "ldap://[2001:db8::7]/c=GB?objectClass?one", "ldap", "[2001:db8::7]", 0, "/c=GB", NULL, "objectClass?one", NULL },
        { "mailto:John.Doe@example.com", "mailto", NULL, 0, "John.Doe@example.com", NULL, NULL, NULL }, 
        { "news:comp.infosystems.www.servers.unix", "news", NULL, 0, "comp.infosystems.www.servers.unix", NULL, NULL, NULL },
        { "tel:+1-816-555-1212", "tel", NULL, 0, "+1-816-555-1212", NULL, NULL, NULL },
        { "telnet://192.0.2.16:80/", "telnet", "192.0.2.16", 80, "/", NULL, NULL, NULL },
        { "urn:oasis:names:specification:docbook:dtd:xml:4.1.2", "urn", NULL, 0, 
          "oasis:names:specification:docbook:dtd:xml:4.1.2", NULL}, 

        /* userinfo */
        { "ftp://jim:bob@jim.com", "ftp", "jim.com", 0, "/", "jim:bob", NULL, NULL },
        { "ldap://fred:bloggs@fish.com/foobar", "ldap", "fish.com", 0, 
          "/foobar", "fred:bloggs", NULL, NULL },

        /* IPv6 literals: */
        { "http://[::1]/foo", "http", "[::1]", 0, "/foo", NULL, NULL, NULL },
        { "http://[a:a:a:a::0]/foo", "http", "[a:a:a:a::0]", 0, "/foo", NULL, NULL, NULL },
        { "http://[::1]:8080/bar", "http", "[::1]", 8080, "/bar", NULL, NULL, NULL },
        { "ftp://[feed::cafe]:555", "ftp", "[feed::cafe]", 555, "/", NULL, NULL, NULL },

        /* Test RFC 6874 syntax, an extension of RFC 3987. */
        { "http://[fe80::cafe%25eth0]:555", "http", "[fe80::cafe%25eth0]", 555, "/", NULL, NULL, NULL },
        { "http://[fe80::cafe%251]:555", "http", "[fe80::cafe%251]", 555, "/", NULL, NULL, NULL },

        { "DAV:", "DAV", NULL, 0, "", NULL, NULL, NULL },
        
        /* Some odd cases: heir-part and relative-ref will both match
         * with a zero-length expansion of "authority" (since *
         * reg-name can be zero-length); so a triple-slash URI-ref
         * will be matched as "//" followed by a zero-length authority
         * followed by a path of "/". */
        { "foo:///", "foo", "", 0, "/", NULL, NULL, NULL },
        { "///", NULL, "", 0, "/", NULL, NULL, NULL },
        /* port grammar is "*DIGIT" so may be empty: */        
        { "ftp://[feed::cafe]:", "ftp", "[feed::cafe]", 0, "/", NULL, NULL, NULL },
        { "ftp://[feed::cafe]:/", "ftp", "[feed::cafe]", 0, "/", NULL, NULL, NULL },
        { "http://foo:/", "http", "foo", 0, "/", NULL, NULL, NULL },

        /* URI-references: */
        { "//foo.com/bar", NULL, "foo.com", 0, "/bar", NULL, NULL, NULL },
        { "//foo.com", NULL, "foo.com", 0, "/", NULL, NULL, NULL },
        { "//[::1]/foo", NULL, "[::1]", 0, "/foo", NULL, NULL, NULL },
        { "/bar", NULL, NULL, 0, "/bar", NULL, NULL, NULL }, /* path-absolute */
        { "foo/bar", NULL, NULL, 0, "foo/bar", NULL, NULL, NULL }, /* path-noscheme */
        { "", NULL, NULL, 0, "", NULL, NULL, NULL }, /* path-empty */

        /* CVE-2007-0157: buffer under-read in 0.26.[012]. */
        { "http://webdav.org\xFF", "http", "webdav.org\xFF", 0, "/", NULL, NULL, NULL },

	{ NULL }
    };
    int n;

    for (n = 0; uritests[n].uri != NULL; n++) {
	ne_uri res;
	const struct test_uri *e = &uritests[n];
	ONV(ne_uri_parse(e->uri, &res) != 0,
	    ("'%s': parse failed", e->uri));
	ONV(res.port != e->port,
	    ("'%s': parsed port was %d not %d", e->uri, res.port, e->port));
	ONCMP(e->scheme, res.scheme, e->uri, "scheme");
	ONCMP(e->host, res.host, e->uri, "host");
	ONV(strcmp(res.path, e->path),
	    ("'%s': parsed path was '%s' not '%s'", e->uri, res.path, e->path));
        ONCMP(e->userinfo, res.userinfo, e->uri, "userinfo");
        ONCMP(e->query, res.query, e->uri, "query");
        ONCMP(e->fragment, res.fragment, e->uri, "fragment");
	ne_uri_free(&res);
    }

    return OK;
}

static int failparse(void)
{
    static const char *uris[] = {
        "http://[::1/",
        "http://[::1]f:80/",
        "http://[::1]]:80/",
        "http://foo/bar asda",
        "http://fish/[foo]/bar",
        "http://foo:80bar",
        "http://foo:80:80/bar",
        "http://foo:8000000000000000000000000000000000000000000000000/bar",
        "http://foo:65536/bar",
        NULL
    };
    int n;
    
    for (n = 0; uris[n] != NULL; n++) {
	ne_uri p;
	ONV(ne_uri_parse(uris[n], &p) == 0,
	    ("`%s' did not fail to parse", uris[n]));
	ne_uri_free(&p);
    }

    return 0;
}

static int unparse(void)
{
    const char *uris[] = {
	"http://foo.com/bar",
	"https://bar.com/foo/wishbone",
	"http://www.random.com:8000/",
	"http://[::1]:8080/",
	"ftp://ftp.foo.bar/abc/def",
	"ftp://joe@bar.com/abc/def",
	"http://a/b?c#d",
	"http://a/b?c",
	"http://a/b#d",
        "mailto:foo@bar.com",
        "//foo.com/bar",
        "//foo.com:8080/bar",
	NULL
    };
    int n;

    for (n = 0; uris[n] != NULL; n++) {
	ne_uri parsed;
	char *unp;

	ONV(ne_uri_parse(uris[n], &parsed),
	    ("failed to parse %s", uris[n]));
	
        if (parsed.port == 0 && parsed.scheme)
            parsed.port = ne_uri_defaultport(parsed.scheme);

	unp = ne_uri_unparse(&parsed);

	ONV(strcmp(unp, uris[n]),
	    ("unparse got %s from %s", unp, uris[n]));
	
        ne_uri_free(&parsed);
	ne_free(unp);
    }

    return OK;    
}

#define BASE "http://a/b/c/d;p?q"

static int resolve(void)
{
    static const struct {
        const char *base, *relative, *expected;
    } ts[] = {
        /* Examples from RFC3986§5.4: */
        { BASE, "g:h", "g:h" },
        { BASE, "g", "http://a/b/c/g" },
        { BASE, "./g", "http://a/b/c/g" },
        { BASE, "g/", "http://a/b/c/g/" },
        { BASE, "/g", "http://a/g" },
        { BASE, "//g", "http://g/" }, /* NOTE: modified to mandate non-empty path */
        { BASE, "?y", "http://a/b/c/d;p?y" },
        { BASE, "g?y", "http://a/b/c/g?y" },
        { BASE, "#s", "http://a/b/c/d;p?q#s" },
        { BASE, "g#s", "http://a/b/c/g#s" },
        { BASE, "g?y#s", "http://a/b/c/g?y#s" },
        { BASE, ";x", "http://a/b/c/;x" },
        { BASE, "g;x", "http://a/b/c/g;x" },
        { BASE, "g;x?y#s", "http://a/b/c/g;x?y#s" },
        { BASE, "", "http://a/b/c/d;p?q" },
        { BASE, ".", "http://a/b/c/" },
        { BASE, "./", "http://a/b/c/" },
        { BASE, "..", "http://a/b/" },
        { BASE, "../", "http://a/b/" },
        { BASE, "../g", "http://a/b/g" },
        { BASE, "../..", "http://a/" },
        { BASE, "../../", "http://a/" },
        { BASE, "../../g", "http://a/g" },
        { BASE, "../../../g", "http://a/g" },
        { BASE, "../../../../g", "http://a/g" },
        { BASE, "/./g", "http://a/g" },
        { BASE, "/../g", "http://a/g" },
        { BASE, "g.", "http://a/b/c/g." },
        { BASE, ".g", "http://a/b/c/.g" },
        { BASE, "g..", "http://a/b/c/g.." },
        { BASE, "..g", "http://a/b/c/..g" },
        { BASE, "./../g", "http://a/b/g" },
        { BASE, "./g/.", "http://a/b/c/g/" },
        { BASE, "g/./h", "http://a/b/c/g/h" },
        { BASE, "g/../h", "http://a/b/c/h" },
        { BASE, "g;x=1/./y", "http://a/b/c/g;x=1/y" },
        { BASE, "g;x=1/../y", "http://a/b/c/y" },
        { BASE, "g?y/./x", "http://a/b/c/g?y/./x" },
        { BASE, "g?y/../x", "http://a/b/c/g?y/../x" },
        { BASE, "g#s/./x", "http://a/b/c/g#s/./x" },
        { BASE, "g#s/../x", "http://a/b/c/g#s/../x" },
        { BASE, "http:g", "http:g" },
        /* Additional examples: */
        { BASE, ".", "http://a/b/c/" },
        { "http://foo.com/alpha/beta", "../gamma", "http://foo.com/gamma" },
        { "http://foo.com/alpha//beta", "../gamma", "http://foo.com/alpha/gamma" },

        { "http://foo.com", "../gamma", "http://foo.com/gamma" },
        { "", "zzz:.", "zzz:" },
        { "", "zzz:./foo", "zzz:foo" },
        { "", "zzz:../foo", "zzz:foo" },
        { "", "zzz:/./foo", "zzz:/foo" },
        { "", "zzz:/.", "zzz:/" },
        { "", "zzz:/../", "zzz:/" },
        { "", "zzz:.", "zzz:" },
        { "", "zzz:..", "zzz:" },
        { "", "zzz://foo@bar/", "zzz://foo@bar/" },
        { "", "zzz://foo/?bar", "zzz://foo/?bar" },
        { "zzz://foo/?bar", "//baz/?jam", "zzz://baz/?jam" },
        { "zzz://foo/baz?biz", "", "zzz://foo/baz?biz" },
        { "zzz://foo/baz", "", "zzz://foo/baz" },
        { "//foo/baz", "", "//foo/baz" },


        { NULL, NULL, NULL }
    };
    size_t n;

    for (n = 0; ts[n].base; n++) {
        ne_uri base, relative, resolved;
        char *actual;

        ONV(ne_uri_parse(ts[n].base, &base),
            ("could not parse base URI '%s'", ts[n].base));

        ONV(ne_uri_parse(ts[n].relative, &relative),
            ("could not parse input URI '%s'", ts[n].relative));

        ONN("bad pointer was returned", 
            ne_uri_resolve(&base, &relative, &resolved) != &resolved);

        ONN("NULL path after resolve", resolved.path == NULL);

        actual = ne_uri_unparse(&resolved);
        
        ONCMP(ts[n].expected, actual, ts[n].relative, "output mismatch");
        
        ne_uri_free(&relative);
        ne_uri_free(&resolved);
        ne_uri_free(&base);
        ne_free(actual);
    }

    return OK;
}

static int copy(void)
{
    static const char *ts[] = {
        "http://jim@foo.com:8080/bar?baz#bee",
        "",
        NULL,
    };
    size_t n;

    for (n = 0; ts[n]; n++) {
        ne_uri parsed, parsed2;
        char *actual;

        ONV(ne_uri_parse(ts[n], &parsed), ("could not parse URI '%s'", ts[n]));
        ONN("ne_uri_copy returned wrong pointer",
            ne_uri_copy(&parsed2, &parsed) != &parsed2);

        actual = ne_uri_unparse(&parsed2);

        ONCMP(ts[n], actual, "copied URI", "unparsed URI");

        ne_uri_free(&parsed2);
        ne_uri_free(&parsed);
        ne_free(actual);
    }

    return OK;
}

static int normalize(void)
{
    static const struct {
        const char *uri, *expect;
        unsigned int flags;
    } ts[] = {
        { "HTTP://EX.com:81/%7e/./%2f", "HTTP://EX.com:81/%7e/./%2f", 0 },

        /* Case. */
        { "HTTP://EX.com/A%2fb%7e?Q%2f#F%2f",
          "http://ex.com/A%2Fb%7E?Q%2F#F%2F",
          NE_URI_NORM_CASE },
        { "http://Us%3a@Ex%c3%aa/", "http://Us%3A@ex%C3%AA/", NE_URI_NORM_CASE },
        /* The zone identifier is case-sensitive. */
        { "http://[FE80::A%25Eth%2d0]/", "http://[fe80::a%25Eth%2d0]/",
          NE_URI_NORM_RFC },

        /* Percent-encoding. */
        { "http://%45x/%41%2d%2E%5f%7e%30", "http://Ex/A-._~0", NE_URI_NORM_PCT },
        { "http://%45x/", "http://ex/", NE_URI_NORM_PCT|NE_URI_NORM_CASE },
        { "http://%7eu@x/?%7e#%7e", "http://~u@x/?~#~", NE_URI_NORM_PCT },
        { "/%2f%3f%23%25%27%00%20", "/%2f%3f%23%25%27%00%20", NE_URI_NORM_PCT },
        /* Must not decode twice. */
        { "/%257e", "/%257e", NE_URI_NORM_RFC },
        /* Invalid sequences: must not create a new valid one. */
        { "/%%37e%2f", "/%%37e%2f", NE_URI_NORM_RFC|NE_URI_NORM_PCHAR },
        { "/%7e%", "/%7e%", NE_URI_NORM_RFC },
        { "/%7e%4", "/%7e%4", NE_URI_NORM_RFC },
        { "/%7e%zz?%7e", "/%7e%zz?~", NE_URI_NORM_RFC },

        /* Dot segments. */
        { "http://x/a/./b/../c/..", "http://x/a/", NE_URI_NORM_DOTS },
        { "http://x/../../a", "http://x/a", NE_URI_NORM_DOTS },
        { "/a/../b", "/b", NE_URI_NORM_DOTS },
        { "../a/./b", "../a/./b", NE_URI_NORM_DOTS },
        { "", "", NE_URI_NORM_RFC },
        { "http://x/a/%2e%2E/b%41", "http://x/b%41", NE_URI_NORM_DOTS },
        { "/a/b/%2e%2e/../c", "/c", NE_URI_NORM_DOTS },
        { "/a%2f../b/%2E", "/a%2F../b/", NE_URI_NORM_RFC },
        { "http://x/a/%2e%2E/b", "http://x/b", NE_URI_NORM_SYNTAX },
        /* Must not turn a path into an authority. */
        { "/a/..//example.com/", "/a/..//example.com/", NE_URI_NORM_RFC },
        { "foo:a/..//x/", "foo:a/..//x/", NE_URI_NORM_RFC },
        { "http://x/a/..//b", "http://x//b", NE_URI_NORM_RFC },
        /* Must not remove an invalid sequence, making the rest valid. */
        { "/a%zz/../%41", "/a%zz/../%41", NE_URI_NORM_RFC },

        /* Scheme. */
        { "http://x:80", "http://x/", NE_URI_NORM_SCHEME },
        { "https://x:80/", "https://x:80/", NE_URI_NORM_SCHEME },
        { "HTTPS://x:443?q", "HTTPS://x/?q", NE_URI_NORM_SCHEME },
        { "ftp://x:21/", "ftp://x:21/", NE_URI_NORM_RFC },
        { "//x:80/", "//x:80/", NE_URI_NORM_RFC },

        /* Path characters. */
        { "/%27%3a%40%2B%2f%7e?%27", "/':@+%2f%7e?%27", NE_URI_NORM_PCHAR },
        { "/%27%2f%7e", "/'%2F~", NE_URI_NORM_RFC|NE_URI_NORM_PCHAR },
        /* Must not turn a path into a scheme. */
        { "a%3ab%27", "a%3ab'", NE_URI_NORM_PCHAR },
        { "%41b:c", "%41b:c", NE_URI_NORM_RFC|NE_URI_NORM_PCHAR },
        { "%41b/%41:c", "Ab/A:c", NE_URI_NORM_RFC|NE_URI_NORM_PCHAR },
        /* Must not add delimiters to the authority. */
        { "http://a%40b%3a1%2fc/", "http://a%40b%3A1%2Fc/",
          NE_URI_NORM_RFC|NE_URI_NORM_PCHAR },
        { "http://u%40v%3aw@x/?a%23b%26c#%23",
          "http://u%40v%3Aw@x/?a%23b%26c#%23",
          NE_URI_NORM_RFC|NE_URI_NORM_PCHAR },
        { NULL }
    };
    size_t n;

    for (n = 0; ts[n].uri; n++) {
        ne_uri src, dest, again;
        char *before, *after, *actual, *twice;

        ONV(ne_uri_parse(ts[n].uri, &src),
            ("could not parse URI '%s'", ts[n].uri));

        before = ne_uri_unparse(&src);
        ONN("return value was not dest",
            ne_uri_normalize(&dest, &src, ts[n].flags) != &dest);
        after = ne_uri_unparse(&src);
        ONCMP(before, after, ts[n].uri, "unmodified source");

        actual = ne_uri_unparse(&dest);
        ONCMP(ts[n].expect, actual, ts[n].uri, "normalized URI");

        /* ne_uri_unparse omits a default port, so check directly. */
        if ((ts[n].flags & NE_URI_NORM_SCHEME) && src.scheme
            && src.port == ne_uri_defaultport(src.scheme))
            ONV(dest.port != 0, ("port %u for '%s'", dest.port, ts[n].uri));
        else
            ONV(dest.port != src.port,
                ("port %u for '%s'", dest.port, ts[n].uri));

        /* Normalizing again must be a no-op. */
        ne_uri_normalize(&again, &dest, ts[n].flags);
        twice = ne_uri_unparse(&again);
        ONCMP(actual, twice, ts[n].uri, "twice-normalized URI");

        ne_free(before);
        ne_free(after);
        ne_free(actual);
        ne_free(twice);
        ne_uri_free(&src);
        ne_uri_free(&dest);
        ne_uri_free(&again);
    }

    return OK;
}

static int normalize_empty(void)
{
    ne_uri src = {0}, dest;

    /* All fields are allowed to be NULL. */
    ne_uri_normalize(&dest, &src, NE_URI_NORM_RFC|NE_URI_NORM_PCHAR);
    ONN("fields set for empty URI",
        dest.scheme || dest.host || dest.userinfo || dest.port
        || dest.path || dest.query || dest.fragment);

    /* ne_uri_parse never gives an empty path with a host. */
    src.scheme = "http";
    src.host = "x";
    src.path = "";
    ne_uri_normalize(&dest, &src, NE_URI_NORM_RFC);
    ONCMP("/", dest.path, "empty path", "path");
    ne_uri_free(&dest);

    return OK;
}

/* Untrusted URIs must be handled in linear time. Quadratic handling
 * of paths of this length takes many times the limit used. */
#define LONG_PATH (256 * 1024)
#define MAX_SECONDS (2)

static int complexity(void)
{
    static const char *const units[] = {
        "/", "/a", "/.", "/./", "/a/..", "/..", "/a/a/..", "//..",
        "/%2e", "/a/%2e%2e", "%2e", "%41", "%27", "%25", "%", ".", "a", ":",
        NULL
    };
    size_t n;

    for (n = 0; units[n]; n++) {
        size_t ulen = strlen(units[n]), len;
        char *path = ne_malloc(LONG_PATH + ulen + 2), *other;
        ne_uri u1 = {0}, u2 = {0}, base = {0}, dest;
        clock_t start;
        double secs;

        path[0] = '/';
        for (len = 1; len < LONG_PATH; len += ulen)
            memcpy(path + len, units[n], ulen);
        path[len] = '\0';
        /* Differ only at the end. */
        other = ne_concat(path, "b", NULL);

        u1.scheme = u2.scheme = base.scheme = "http";
        u1.host = u2.host = base.host = "x";
        base.path = "/";
        u1.path = path;
        u2.path = other;

        start = clock();

        ne_uri_normalize(&dest, &u1, NE_URI_NORM_RFC|NE_URI_NORM_PCHAR);
        ne_uri_free(&dest);
        ne_uri_resolve(&base, &u1, &dest);
        ne_uri_free(&dest);
        ne_uri_cmp(&u1, &u2);
        ne_path_compare(path, other);
        ne_path_childof(path, other);

        secs = (double)(clock() - start) / CLOCKS_PER_SEC;
        ONV(secs > MAX_SECONDS,
            ("took %.1f seconds for path of repeated '%s'", secs, units[n]));

        ne_free(path);
        ne_free(other);
    }

    return OK;
}

ne_test tests[] = {
    T(simple),
    T(simple_ssl),
    T(no_path),
    T(escapes),
    T(parents),
    T(compares),
    T(cmp),
    T(children),
    T(slash),
    T(default_port),
    T(parse),
    T(failparse),
    T(unparse),
    T(resolve),
    T(copy),
    T(normalize),
    T(normalize_empty),
    T(complexity),
    T(NULL)
};
