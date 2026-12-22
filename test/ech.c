/* 
   Tests for HTTPS record lookup and TLS Encrypted Client Hello
   Copyright (C) 2026, Joe Orton <joe@manyfish.co.uk>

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

/* The ldns resolver can only use the nameserver configured in
 * /etc/resolv.conf, on port 53. These tests run dnsmasq on 127.0.0.1
 * port 53, and are skipped unless TEST_DNS is set in the environment
 * to show that resolv.conf refers to that address. */

#include "config.h"

#include <sys/types.h>
#include <sys/wait.h>

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <ldns/ldns.h>

#ifdef HAVE_ECH
#include <openssl/ssl.h>
#include <openssl/ech.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#endif

#include "ne_session.h"
#include "ne_request.h"
#include "ne_socket.h"
#include "ne_ssl.h"
#include "ne_string.h"
#include "ne_utils.h"
#include "ne_alloc.h"

#include "tests.h"
#include "child.h"
#include "utils.h"

static pid_t dns_child = -1;

#define DNS_CONF "dnsmasq.conf"
#define DNS_PID "dnsmasq.pid"

/* Write the dnsmasq configuration for a record in zone file format.
 * The rdata for an HTTPS record must be given in hex. */
static int write_record(FILE *fp, const char *line)
{
    ldns_rr *rr;
    ldns_status status = ldns_rr_new_frm_str(&rr, line, 0, NULL, NULL);
    ldns_rr_type type;
    char *name, *addr;
    size_t n, m;

    ONV(status != LDNS_STATUS_OK,
        ("bad record `%s': %s", line, ldns_get_errorstr_by_id(status)));

    type = ldns_rr_get_type(rr);
    name = ldns_rdf2str(ldns_rr_owner(rr));
    name[strlen(name) - 1] = '\0'; /* remove trailing dot. */

    if (type == LDNS_RR_TYPE_HTTPS) {
        fprintf(fp, "dns-rr=%s,%d,", name, type);
        for (n = 0; n < ldns_rr_rd_count(rr); n++) {
            const ldns_rdf *rdf = ldns_rr_rdf(rr, n);
            const unsigned char *data = ldns_rdf_data(rdf);

            for (m = 0; m < ldns_rdf_size(rdf); m++)
                fprintf(fp, "%02x", data[m]);
        }
        fputc('\n', fp);
    }
    else {
        addr = ldns_rdf2str(ldns_rr_rdf(rr, 0));
        fprintf(fp, "host-record=%s,%s\n", name, addr);
        free(addr);
    }

    free(name);
    ldns_rr_free(rr);
    return OK;
}

/* Start a DNS server for the newline-separated records in zone. */
static int start_dns(const char *zone)
{
    FILE *fp = fopen(DNS_CONF, "w");
    char *copy, *ptr, cwd[1024];
    int n;

    ONN("could not create " DNS_CONF, fp == NULL);
    fputs("listen-address=127.0.0.1\n" "bind-interfaces\n" "user=root\n"
          "no-resolv\n" "no-hosts\n" "local=/test/\n" "local-ttl=300\n", fp);

    /* An absolute path is needed since dnsmasq changes directory. */
    ONN("getcwd failed", getcwd(cwd, sizeof cwd) == NULL);
    fprintf(fp, "pid-file=%s/" DNS_PID "\n", cwd);

    ptr = copy = ne_strdup(zone);
    while (ptr && *ptr) CALL(write_record(fp, ne_token(&ptr, '\n')));
    ne_free(copy);
    ONN("could not write " DNS_CONF, fclose(fp));

    unlink(DNS_PID);
    dns_child = fork();
    ONN("could not fork", dns_child < 0);

    if (dns_child == 0) {
        execlp("dnsmasq", "dnsmasq", "--keep-in-foreground",
               "--conf-file=" DNS_CONF, NULL);
        perror("could not run dnsmasq");
        _exit(127);
    }

    /* The PID file is created once the server is listening. */
    for (n = 0; n < 500 && access(DNS_PID, F_OK); n++) {
        if (waitpid(dns_child, NULL, WNOHANG)) {
            dns_child = -1;
            t_context("dnsmasq failed to start");
            return FAIL;
        }
        usleep(10000);
    }

    ONN("timeout starting dnsmasq", n == 500);
    return OK;
}

static void stop_dns(void)
{
    if (dns_child > 0) {
        kill(dns_child, SIGTERM);
        waitpid(dns_child, NULL, 0);
        dns_child = -1;
    }
}

static int init(void)
{
    if (getenv("TEST_DNS") == NULL) {
        t_context("TEST_DNS not set, skipping tests using dnsmasq");
        return SKIPREST;
    }

    return lookup_localhost();
}

#define TTL " 300 IN HTTPS "

/* Check that the given targets are returned in order for a lookup of
 * hostname. A NULL-terminated list is passed. */
static int check_targets(const char *hostname, const char *const *targets)
{
    ne_sock_addr *sa = ne_addr_resolve(hostname, NE_ADDR_HTTPS);
    const ne_inet_addr *ia;
    char err[256];

    if (targets[0] == NULL) {
        ONV(ne_addr_result(sa) == 0, ("lookup of %s succeeded", hostname));
        ONN("empty error string", *ne_addr_error(sa, err, sizeof err) == '\0');
        ONN("data returned after failure",
            ne_addr_getdata(sa, NE_ADDR_SVCB) != NULL);
        ne_addr_destroy(sa);
        return OK;
    }

    ONV(ne_addr_result(sa), ("lookup of %s failed: %s", hostname,
                             ne_addr_error(sa, err, sizeof err)));

    for (ia = ne_addr_first(sa); ia; ia = ne_addr_next(sa)) {
        const ne_addr_data *data = ne_addr_getdata(sa, NE_ADDR_SVCB);

        ONV(data == NULL, ("no data for %s", hostname));
        ONV(*targets == NULL,
            ("extra record for %s: %s", hostname, data->svcb.target));
        ONCMPN(*targets, data->svcb.target, hostname, "target");
        ONV(ne_addr_ttl(sa) != 300, ("TTL was %u", ne_addr_ttl(sa)));
        targets++;
    }

    ONV(*targets, ("missing record for %s: %s", hostname, *targets));
    ONN("not NULL after last record", ne_addr_next(sa) != NULL);
    ONN("data returned after last record",
        ne_addr_getdata(sa, NE_ADDR_SVCB) != NULL);

    ne_addr_destroy(sa);
    return OK;
}

/* Test ordering and filtering of records. */
static int https_records(void)
{
    static const char zone[] =
        "order.test." TTL "5 five.test. alpn=h2\n"
        "order.test." TTL "1 one.test. alpn=h2\n"
        "order.test." TTL "3 . alpn=h2\n"
        /* Any records using an unknown mandatory key must be ignored. */
        "filter.test." TTL "1 unknown.test. mandatory=key999 key999=foo\n"
        "filter.test." TTL "2 h2only.test. alpn=h2 no-default-alpn\n"
        "filter.test." TTL "3 known.test. mandatory=alpn alpn=h2\n"
        "filter.test." TTL "4 noparams.test.\n"
        "allbad.test." TTL "1 . mandatory=key999 key999=foo\n"
        "address.test. 300 IN A 127.0.0.1\n"
        /* AliasMode. */
        "alias.test." TTL "0 alias2.test.\n"
        "alias.test." TTL "1 notused.test.\n"
        "alias2.test." TTL "0 order.test.\n"
        "loop.test." TTL "0 loop.test.\n"
        "nowhere.test." TTL "0 absent.test.\n"
        "unavail.test." TTL "0 .\n";
    static const struct {
        const char *host, *targets[4];
    } ts[] = {
        { "order.test", { "one.test", "order.test", "five.test" } },
        { "filter.test", { "h2only.test", "known.test", "noparams.test" } },
        { "allbad.test", { NULL } },
        { "address.test", { NULL } },
        { "absent.test", { NULL } },
        { "alias.test", { "one.test", "order.test", "five.test" } },
        { "loop.test", { NULL } },
        { "nowhere.test", { NULL } },
        { "unavail.test", { NULL } },
        { "127.0.0.1", { NULL } },
        { "", { NULL } },
        { NULL }
    };
    unsigned n;
    int ret = OK;

    CALL(start_dns(zone));

    for (n = 0; ts[n].host && ret == OK; n++)
        ret = check_targets(ts[n].host, ts[n].targets);

    stop_dns();
    return ret;
}

static int https_params(void)
{
    static const char zone[] =
        "x.test." TTL "1 . alpn=h2,http/1.1 no-default-alpn port=8443 ech=AAECAwQ=\n"
        "x.test." TTL "2 .\n";
    ne_sock_addr *sa;
    const ne_addr_data *data;

    CALL(start_dns(zone));
    sa = ne_addr_resolve("x.test", NE_ADDR_HTTPS);
    stop_dns();

    ONN("lookup failed", ne_addr_result(sa));
    ne_addr_first(sa);
    data = ne_addr_getdata(sa, NE_ADDR_SVCB);
    ONN("no data for first record", data == NULL);
    ONV(data->svcb.priority != 1, ("priority was %u", data->svcb.priority));
    ONV(data->svcb.port != 8443, ("port was %u", data->svcb.port));
    ONN("no presentation format", data->svcb.params == NULL
        || strstr(data->svcb.params, "port=8443") == NULL);
    ONN("bad ALPN data", data->svcb.alpn == NULL || data->svcb.alpnlen != 12
        || memcmp(data->svcb.alpn, "\2h2\10http/1.1", 12)
        || !data->svcb.no_default_alpn);
    ONN("bad ECH data", data->svcb.ech == NULL || data->svcb.echlen != 5
        || memcmp(data->svcb.ech, "\0\1\2\3\4", 5));

    ONN("no second record", ne_addr_next(sa) == NULL);
    data = ne_addr_getdata(sa, NE_ADDR_SVCB);
    ONN("no data for second record", data == NULL);
    ONN("unexpected data for second record",
        data->svcb.port || data->svcb.ech || data->svcb.echlen
        || data->svcb.alpn || data->svcb.alpnlen
        || data->svcb.no_default_alpn);

    ne_addr_destroy(sa);
    return OK;
}

#ifdef HAVE_ECH

/* These names are all present in ech.cert. */
#define ORIGIN "origin.test"
#define PUBLIC "public.test"

#define CONFIG_LEN (1024)

/* Fail with the given message and all OpenSSL errors if x is true. */
#define ONSSL(msg, x) ONV((x), (msg ": %s", ssl_errors()))

static const char *ssl_errors(void)
{
    static char buf[1024];
    BIO *bio = BIO_new(BIO_s_mem());
    int len;

    ERR_print_errors(bio);
    len = BIO_read(bio, buf, sizeof(buf) - 1);
    buf[len > 0 ? len : 0] = '\0';
    BIO_free(bio);
    return buf;
}

/* Create a new ECH key and matching ECHConfigList; for_retry is as
 * taken by OSSL_ECHSTORE_read_pem(). */
static int make_config(OSSL_ECHSTORE **store, int for_retry,
                       unsigned char *config, size_t *len)
{
    OSSL_HPKE_SUITE suite = OSSL_HPKE_SUITE_DEFAULT;
    BIO *bio = BIO_new(BIO_s_mem()), *copy;
    char *name, *header, *pem;
    EVP_PKEY *pkey;
    unsigned char *data;
    long dlen, plen;

    *store = OSSL_ECHSTORE_new(NULL, NULL);
    ONSSL("could not create ECH key", *store == NULL
        || OSSL_ECHSTORE_new_config(*store, OSSL_ECH_CURRENT_VERSION, 0,
                                    PUBLIC, suite) != 1);
    ONSSL("could not write ECH key",
          OSSL_ECHSTORE_write_pem(*store, 0, bio) != 1);

    /* The key must be loaded from PEM to be usable by a server with
     * OpenSSL 4.0.0. */
    OSSL_ECHSTORE_free(*store);
    *store = OSSL_ECHSTORE_new(NULL, NULL);
    plen = BIO_get_mem_data(bio, &pem);
    copy = BIO_new_mem_buf(pem, plen);
    pkey = PEM_read_bio_PrivateKey(copy, NULL, NULL, NULL);
    ONSSL("could not read private key", *store == NULL || pkey == NULL);
    ONV(OSSL_ECHSTORE_set1_key_and_read_pem(*store, pkey, copy,
                                            for_retry) != 1,
        ("could not load ECH key (%s from provider %s): %s",
         EVP_PKEY_get0_type_name(pkey),
         OSSL_PROVIDER_get0_name(EVP_PKEY_get0_provider(pkey)),
         ssl_errors()));
    EVP_PKEY_free(pkey);
    BIO_free(copy);

    *len = 0;
    while (PEM_read_bio(bio, &name, &header, &data, &dlen)) {
        if (strcmp(name, "ECHCONFIG") == 0 && dlen < CONFIG_LEN) {
            memcpy(config, data, dlen);
            *len = dlen;
        }
        OPENSSL_free(name);
        OPENSSL_free(header);
        OPENSSL_free(data);
    }
    ERR_clear_error();
    BIO_free(bio);

    ONN("no ECHConfigList found", *len == 0);
    return OK;
}

struct ech_server {
    OSSL_ECHSTORE *store; /* ECH keys, or NULL to not support ECH. */
    const char *cert;
};

/* Server which reports whether ECH was used in the response. */
static int serve_ech(ne_socket *sock, void *userdata)
{
    struct ech_server *srv = userdata;
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    char buf[2048], *inner = NULL, *outer = NULL;
    const char *sni;
    size_t len = 0;
    SSL *ssl;
    int ret;

    ONSSL("could not load server cert",
        SSL_CTX_use_certificate_file(ctx, srv->cert, SSL_FILETYPE_PEM) != 1
        || SSL_CTX_use_PrivateKey_file(ctx, "server.key",
                                       SSL_FILETYPE_PEM) != 1);
    ONSSL("could not set ECH keys",
        srv->store && SSL_CTX_set1_echstore(ctx, srv->store) != 1);

    ssl = SSL_new(ctx);
    SSL_set_fd(ssl, ne_sock_fd(sock));

    /* The client is expected to drop the connection if ECH is
     * rejected, so it's not an error if the handshake fails. */
    if (SSL_accept(ssl) == 1) {
        while (len < sizeof(buf) - 1
               && (ret = SSL_read(ssl, buf + len, sizeof(buf) - 1 - len)) > 0) {
            len += ret;
            buf[len] = '\0';
            if (strstr(buf, "\r\n\r\n")) break;
        }

        ret = SSL_ech_get1_status(ssl, &inner, &outer);
        sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);

        ne_snprintf(buf, sizeof buf,
                    "HTTP/1.1 200 OK\r\n" "Content-Length: 0\r\n"
                    "Connection: close\r\n" "X-ECH: %s\r\n" "X-Names: %s/%s\r\n"
                    "\r\n", ret == SSL_ECH_STATUS_SUCCESS ? "yes" : "no",
                    sni ? sni : "-", outer ? outer : "-");
        SSL_write(ssl, buf, strlen(buf));
        SSL_shutdown(ssl);
        OPENSSL_free(inner);
        OPENSSL_free(outer);
    }

    ERR_clear_error();
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return OK;
}

/* Append record for 'name' at given port to the zone, followed by
 * SvcParams, and the ech= parameter if config is non-NULL. */
static void add_https(ne_buffer *zone, const char *name, unsigned int port,
                      const char *params, const unsigned char *config,
                      size_t len)
{
    char prefix[40];

    ne_snprintf(prefix, sizeof prefix, "_%u._https.", port);
    ne_buffer_concat(zone, port ? prefix : "", name, "." TTL, params, NULL);
    if (config) {
        char *b64 = ne_base64(config, len);

        ne_buffer_concat(zone, " ech=", b64, NULL);
        ne_free(b64);
    }
    ne_buffer_zappend(zone, "\n");
}

/* Append an address record. */
static void add_address(ne_buffer *zone, const char *name, const char *addr)
{
    ne_buffer_concat(zone, name, ". 300 IN ",
                     strchr(addr, ':') ? "AAAA " : "A ", addr, "\n", NULL);
}

static ne_session *ech_session(unsigned int port)
{
    ne_session *sess = ne_session_create("https", ORIGIN, port);
    ne_ssl_certificate *ca = ne_ssl_cert_read("ca/cert.pem");

    if (ca) {
        ne_ssl_trust_cert(sess, ca);
        ne_ssl_cert_free(ca);
    }

    ne_set_session_flag(sess, NE_SESSFLAG_TLS_ECH, 1);
    return sess;
}

/* Send a request, which should succeed; fails unless ECH was used or
 * not used as expected. */
static int expect_ech(ne_session *sess, int used)
{
    ne_request *req = ne_request_create(sess, "GET", "/");
    const char *names = used ? ORIGIN "/" PUBLIC : ORIGIN "/-", *value;

    ONREQ(ne_request_dispatch(req));
    value = ne_get_response_header(req, "X-ECH");
    ONN("no X-ECH header", value == NULL);
    ONV(strcmp(value, used ? "yes" : "no"), ("server reports ECH: %s", value));

    /* The real name must be only visible in the inner hello. */
    value = ne_get_response_header(req, "X-Names");
    ONCMP(names, value, "ECH", "names");

    ne_request_destroy(req);
    return OK;
}

/* Bits for the ech_lookup() test cases. */
#define ECH_USED (1) /* ECH is used. */
#define NO_FLAG (2) /* don't set the session flag. */
#define ADDRLIST (4) /* use an address list. */
#define BARE_NAME (8) /* publish records without the port prefix */

/* Test handling of each kind of record published for the origin. */
static int ech_lookup(void)
{
    /* Dead address: nothing listens here. */
    static const char dead[] = "127.0.0.2";
    static const struct {
        const char *what;
        /* Records for the origin; '@' is replaced with the port. A
         * valid config is used if ech is non-zero. */
        struct {
            const char *params;
            int ech;
        } rrs[2];
        int flags;
        const char *address; /* address for origin if not localhost. */
    } ts[] = {
        { "ECH config", { { "1 " ORIGIN ".", 1 } }, ECH_USED },
        { "ECH config and other parameters",
          { { "1 " ORIGIN ". alpn=h2,http/1.1", 1 } }, ECH_USED },
        { "no HTTPS record", { { NULL } } },
        /* Regression test for a crash. */
        { "no ech parameter", { { "1 " ORIGIN ". alpn=h2" } } },
        { "no parameters", { { "1 " ORIGIN "." } } },
        { "malformed config", { { "1 " ORIGIN ". ech=AAECAwQ=" } } },
        { "unknown config version",
          { { "1 " ORIGIN ". ech=AAj//wAEAQIDBA==" } } },
        { "malformed config first",
          { { "1 " ORIGIN ". ech=AAECAwQ=" }, { "2 " ORIGIN ".", 1 } },
          ECH_USED },
        { "no ech parameter in first record",
          { { "1 " ORIGIN ". alpn=h2" }, { "2 " ORIGIN ".", 1 } },
          ECH_USED },
        { "HTTP/1.1 is not supported",
          { { "1 " ORIGIN ". alpn=h2 no-default-alpn", 1 } } },
        { "HTTP/1.1 is listed",
          { { "1 " ORIGIN ". alpn=h2,http/1.1 no-default-alpn", 1 } },
          ECH_USED },
        { "different port", { { "1 " ORIGIN ". port=1", 1 } } },
        { "record for port 443", { { "1 " ORIGIN ".", 1 } }, BARE_NAME },
        /* The address of the target must be used, not the origin. */
        { "different target", { { "1 target.test.", 1 } }, ECH_USED, dead },
        { "alias", { { "0 alias.test." } }, ECH_USED, dead },
        { "unresolvable target",
          { { "1 absent.test.", 1 }, { "2 " ORIGIN ".", 1 } }, ECH_USED },
        { "flag not set", { { "1 " ORIGIN ".", 1 } }, NO_FLAG },
        { "address list", { { "1 " ORIGIN ".", 1 } }, ADDRLIST },
        { NULL }
    };
    unsigned char config[CONFIG_LEN];
    size_t len;
    struct ech_server srv = { NULL, "ech.cert" };
    unsigned n, m;

    CALL(make_config(&srv.store, OSSL_ECH_NO_RETRY, config, &len));

    for (n = 0; ts[n].what; n++) {
        ne_buffer *zone = ne_buffer_create();
        const ne_inet_addr *addrs[1];
        ne_inet_addr *ia = get_lh_inet_addr();
        unsigned int port;
        ne_session *sess;
        int ret;

        NE_DEBUG(NE_DBG_SSL, "ech: Test case: %s\n", ts[n].what);

        CALL(new_spawn_server(1, serve_ech, &srv, &port));

        add_address(zone, ORIGIN,
                    ts[n].address ? ts[n].address : get_lh_addr());
        add_address(zone, "target.test", get_lh_addr());
        add_https(zone, "alias.test", 0, "1 target.test.", config, len);
        for (m = 0; m < 2 && ts[n].rrs[m].params; m++)
            add_https(zone, ORIGIN, ts[n].flags & BARE_NAME ? 0 : port,
                      ts[n].rrs[m].params,
                      ts[n].rrs[m].ech ? config : NULL, len);
        CALL(start_dns(zone->data));

        sess = ech_session(port);
        if (ts[n].flags & NO_FLAG)
            ne_set_session_flag(sess, NE_SESSFLAG_TLS_ECH, 0);
        if (ts[n].flags & ADDRLIST) {
            addrs[0] = ia;
            ne_set_addrlist(sess, addrs, 1);
        }

        ret = expect_ech(sess, ts[n].flags & ECH_USED);
        stop_dns();
        if (ret) {
            char *err = ne_strdup(test_context);

            t_context("%s: %s", ts[n].what, err);
            ne_free(err);
            reap_server();
            return ret;
        }

        CALL(destroy_and_wait(sess));
        ne_iaddr_free(ia);
        ne_buffer_destroy(zone);
    }

    OSSL_ECHSTORE_free(srv.store);
    return OK;
}

/* Accept any certificate, storing the failures. */
static int accept_cert(void *userdata, int failures,
                       const ne_ssl_certificate *cert)
{
    int *flags = userdata;

    if (flags) *flags = failures;
    return 0;
}

/* Publish a config not known to the server, which uses given ECH keys
 * and cert, and accepts 'count' connections. */
static int reject_ech(ne_session **sess, OSSL_ECHSTORE *store,
                      const char *cert, int count)
{
    static struct ech_server srv;
    unsigned char config[CONFIG_LEN];
    ne_buffer *zone = ne_buffer_create();
    OSSL_ECHSTORE *stale;
    unsigned int port;
    size_t len;

    CALL(make_config(&stale, OSSL_ECH_NO_RETRY, config, &len));
    OSSL_ECHSTORE_free(stale);

    srv.store = store;
    srv.cert = cert;
    CALL(new_spawn_server(count, serve_ech, &srv, &port));

    add_address(zone, ORIGIN, get_lh_addr());
    add_https(zone, ORIGIN, port, "1 " ORIGIN ".", config, len);
    CALL(start_dns(zone->data));
    ne_buffer_destroy(zone);

    *sess = ech_session(port);
    return OK;
}

/* The server rejects ECH but provides a new config, which should be
 * used, including for later connections. */
static int ech_retry(void)
{
    unsigned char config[CONFIG_LEN];
    OSSL_ECHSTORE *store;
    ne_session *sess;
    size_t len;
    int ret;

    CALL(make_config(&store, OSSL_ECH_FOR_RETRY, config, &len));
    CALL(reject_ech(&sess, store, "ech.cert", 3));
    ret = expect_ech(sess, 1);
    if (ret == OK) ret = expect_ech(sess, 1);
    stop_dns();
    CALL(ret);
    OSSL_ECHSTORE_free(store);
    return destroy_and_wait(sess);
}

/* The server does not support ECH. */
static int ech_disabled(void)
{
    ne_session *sess;
    int ret;

    CALL(reject_ech(&sess, NULL, "ech.cert", 3));
    ret = expect_ech(sess, 0);
    if (ret == OK) ret = expect_ech(sess, 0);
    stop_dns();
    CALL(ret);
    return destroy_and_wait(sess);
}

/* A verification callback works as normal if ECH is accepted. */
static int ech_verify(void)
{
    unsigned char config[CONFIG_LEN];
    struct ech_server srv = { NULL, "server.cert" };
    ne_buffer *zone = ne_buffer_create();
    ne_session *sess;
    unsigned int port;
    size_t len;
    int ret, failures = 0;

    CALL(make_config(&srv.store, OSSL_ECH_NO_RETRY, config, &len));
    CALL(new_spawn_server(1, serve_ech, &srv, &port));

    add_address(zone, ORIGIN, get_lh_addr());
    add_https(zone, ORIGIN, port, "1 " ORIGIN ".", config, len);
    CALL(start_dns(zone->data));
    ne_buffer_destroy(zone);

    sess = ech_session(port);
    ne_ssl_set_verify(sess, accept_cert, &failures);
    ret = expect_ech(sess, 1);
    stop_dns();
    CALL(ret);
    ONV(failures != NE_SSL_IDMISMATCH, ("failures were %d", failures));

    OSSL_ECHSTORE_free(srv.store);
    return destroy_and_wait(sess);
}

/* The server rejects ECH but isn't authenticated, so the real name
 * must not be exposed by trying again. */
static int fail_ech_untrusted(void)
{
    static const char *const certs[] = {
        "ssigned.pem", /* not trusted */
        "server.cert", /* trusted, but doesn't match the public name */
        NULL
    };
    unsigned n;

    for (n = 0; certs[n]; n++) {
        ne_session *sess;
        int ret;

        /* The server is able to accept a second connection. */
        CALL(reject_ech(&sess, NULL, certs[n], 2));
        ne_ssl_set_verify(sess, accept_cert, NULL);
        ret = any_request(sess, "/");
        stop_dns();
        ONV(ret != NE_ERROR, ("%s: request got %d not error: %s", certs[n],
                              ret, ne_get_error(sess)));
        ONV(dead_server(), ("%s: connection was retried", certs[n]));
        ne_session_destroy(sess);
        reap_server();
    }

    return OK;
}

/* Test ne_ssl_context_set_ech() directly. */
static int context_set_ech(void)
{
    unsigned char config[CONFIG_LEN];
    ne_ssl_context *ctx = ne_ssl_context_create(NE_SSL_CTX_CLIENT);
    OSSL_ECHSTORE *store;
    size_t len;

    CALL(make_config(&store, OSSL_ECH_NO_RETRY, config, &len));

    ONN("valid config failed", ne_ssl_context_set_ech(ctx, config, len));
    ONN("truncated config allowed",
        ne_ssl_context_set_ech(ctx, config, len - 1) == 0);
    ONN("empty config allowed", ne_ssl_context_set_ech(ctx, config, 0) == 0);
    ONN("could not disable ECH", ne_ssl_context_set_ech(ctx, NULL, 0));

    ne_ssl_context_destroy(ctx);
    OSSL_ECHSTORE_free(store);
    return OK;
}
#endif

ne_test tests[] = {
    T_LEAKY(init),
    T(https_records),
    T(https_params),
#ifdef HAVE_ECH
    T(ech_lookup),
    T(ech_retry),
    T(ech_disabled),
    T(ech_verify),
    T(fail_ech_untrusted),
    T(context_set_ech),
#endif
    T(NULL)
};
