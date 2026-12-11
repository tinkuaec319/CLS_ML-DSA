/*
 * mldsa_cls.c -- Reference implementation of the black-box ML-DSA
 * identity-based signature (IBS) and certificateless signature (CLS)
 * constructions, with registered-upk-bound verification.
 *
 * Every primitive call goes through the FIPS 204 external ("pure") interface
 * ML-DSA.Sign(sk, M, ctx) / ML-DSA.Verify(pk, M, sigma, ctx), provided here by
 * liboqs (OQS_SIG_sign_with_ctx_str / OQS_SIG_verify_with_ctx_str).
 *
 * Research code: it validates correctness, sizes and the attacks discussed in
 * the paper and measures cost.  It does not zeroize secrets.
 *
 * Usage: ./mldsa_cls [iterations]      (default 1000)
 */
#define _POSIX_C_SOURCE 200809L
#include <oqs/oqs.h>
#include <oqs/sha3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ---------------- domain-separation contexts (FIPS 204 ctx) --------------- */
#define CTX_IBS_CERT "MLDSA-IBS-v1/cert"
#define CTX_IBS_SIG  "MLDSA-IBS-v1/sig"
#define CTX_CLS_POP  "MLDSA-CLS-v1/pop"
#define CTX_CLS_PPK  "MLDSA-CLS-v1/ppk"
#define CTX_CLS_KC   "MLDSA-CLS-v1/kc"
#define CTX_CLS_P    "MLDSA-CLS-v1/p"
#define CTX_CLS_U    "MLDSA-CLS-v1/u"

/* ---------------- injective encoding <x1,...,xn> ---------------------------
 * enc(x1,...,xn) = len32(x1)||x1||...||len32(xn)||xn  (big-endian lengths).
 * Prefix-free per field, hence injective for a fixed arity.                  */
typedef struct { uint8_t *p; size_t n, cap; } buf;
static void b_init(buf *b) { b->p = NULL; b->n = b->cap = 0; }
static void b_free(buf *b) { free(b->p); b_init(b); }
static void b_put(buf *b, const uint8_t *x, size_t len) {
    size_t need = b->n + 4 + len;
    if (need > b->cap) { b->cap = 2 * need; b->p = realloc(b->p, b->cap); if (!b->p) abort(); }
    b->p[b->n] = (uint8_t)(len >> 24); b->p[b->n + 1] = (uint8_t)(len >> 16);
    b->p[b->n + 2] = (uint8_t)(len >> 8); b->p[b->n + 3] = (uint8_t)len;
    if (len) memcpy(b->p + b->n + 4, x, len);
    b->n = need;
}
static void b_putb(buf *b, const buf *x) { b_put(b, x->p, x->n); }

/* identity = <name, epoch>; the epoch gives expiry / revocation granularity */
typedef struct { const char *name; uint64_t epoch; } ident_t;
static void enc_id(buf *b, const ident_t *id) {
    uint8_t e[8]; for (int i = 0; i < 8; i++) e[i] = (uint8_t)(id->epoch >> (56 - 8 * i));
    buf t; b_init(&t); b_put(&t, (const uint8_t *)id->name, strlen(id->name)); b_put(&t, e, 8);
    b_putb(b, &t); b_free(&t);
}

/* ---------------- thin ML-DSA wrappers ------------------------------------ */
static const OQS_SIG *S;               /* current parameter set */
typedef struct { uint8_t *pk, *sk; } kp;
typedef struct { uint8_t *s; size_t n; } sig;
static void kgen(kp *k) {
    k->pk = malloc(S->length_public_key); k->sk = malloc(S->length_secret_key);
    if (OQS_SIG_keypair(S, k->pk, k->sk) != OQS_SUCCESS) abort();
}
static void kfree(kp *k) { free(k->pk); free(k->sk); }
static void dsign(sig *o, const uint8_t *sk, const buf *m, const char *ctx) {
    o->s = malloc(S->length_signature);
    if (OQS_SIG_sign_with_ctx_str(S, o->s, &o->n, m->p, m->n, (const uint8_t *)ctx, strlen(ctx), sk) != OQS_SUCCESS) abort();
}
static int dverify(const uint8_t *pk, const buf *m, const sig *s, const char *ctx) {
    return OQS_SIG_verify_with_ctx_str(S, m->p, m->n, s->s, s->n, (const uint8_t *)ctx, strlen(ctx), pk) == OQS_SUCCESS;
}
static sig scopy(const sig *a) { sig r; r.n = a->n; r.s = malloc(a->n); memcpy(r.s, a->s, a->n); return r; }
static uint8_t *pcopy(const uint8_t *pk) { uint8_t *r = malloc(S->length_public_key); memcpy(r, pk, S->length_public_key); return r; }

/* ========================= IBS (certification-based) ===================== */
typedef struct { kp u; sig cert; } ibs_usk;
typedef struct { uint8_t *pk; sig cert, s; } ibs_sig;

static void m_ibs_cert(buf *m, const ident_t *id, const uint8_t *pk) { b_init(m); enc_id(m, id); b_put(m, pk, S->length_public_key); }
static void m_ibs_sig(buf *m, const ident_t *id, const uint8_t *mu, size_t l) { b_init(m); enc_id(m, id); b_put(m, mu, l); }

static void ibs_extract(const kp *mk, const ident_t *id, ibs_usk *u) {
    buf m; kgen(&u->u); m_ibs_cert(&m, id, u->u.pk); dsign(&u->cert, mk->sk, &m, CTX_IBS_CERT); b_free(&m);
}
static void ibs_sign(const ibs_usk *u, const ident_t *id, const uint8_t *mu, size_t l, ibs_sig *o) {
    buf m; m_ibs_sig(&m, id, mu, l);
    o->pk = pcopy(u->u.pk); o->cert = scopy(&u->cert); dsign(&o->s, u->u.sk, &m, CTX_IBS_SIG); b_free(&m);
}
static int ibs_verify(const uint8_t *mpk, const ident_t *id, const uint8_t *mu, size_t l, const ibs_sig *o) {
    buf m; int ok;
    m_ibs_cert(&m, id, o->pk); ok = dverify(mpk, &m, &o->cert, CTX_IBS_CERT); b_free(&m);
    if (!ok) return 0;
    m_ibs_sig(&m, id, mu, l); ok = dverify(o->pk, &m, &o->s, CTX_IBS_SIG); b_free(&m);
    return ok;
}
static void ibs_sig_free(ibs_sig *o) { free(o->pk); free(o->cert.s); free(o->s.s); }

/* ============================ CLS ======================================== */
typedef struct { uint8_t *X, *pkp; sig sppk; uint8_t h[64]; } upk_t; /* public key (+ cached digest) */
typedef struct { kp x; kp p; } usk_t;                           /* full secret */
typedef struct { sig sp, su; } clsig;                           /* signature   */

/* Variant switch.  0 (default, as analysed in the paper): signed messages
 * contain the full encoding of upk.  1: they contain h = SHAKE256(enc(upk), 64),
 * computed once and cached with the validated key (adds a collision-resistance
 * term to the bounds, see the paper's remark on hashed upk).                   */
static int UPK_DIGEST = 0;
static void upk_full(buf *t, const upk_t *u) {
    b_init(t); b_put(t, u->X, S->length_public_key); b_put(t, u->pkp, S->length_public_key); b_put(t, u->sppk.s, u->sppk.n);
}
static void upk_hash(upk_t *u) { buf t; upk_full(&t, u); OQS_SHA3_shake256(u->h, 64, t.p, t.n); b_free(&t); }
static void enc_upk(buf *b, const upk_t *u) {
    if (UPK_DIGEST) { b_put(b, u->h, 64); return; }
    buf t; upk_full(&t, u); b_putb(b, &t); b_free(&t);
}
static void m_pop(buf *m, const ident_t *id, const uint8_t *X, const uint8_t *nonce) { b_init(m); enc_id(m, id); b_put(m, X, S->length_public_key); b_put(m, nonce, 32); }
static void m_ppk(buf *m, const ident_t *id, const uint8_t *X, const uint8_t *pkp) { b_init(m); enc_id(m, id); b_put(m, X, S->length_public_key); b_put(m, pkp, S->length_public_key); }
static void m_kc(buf *m, const ident_t *id, const uint8_t *pkp) { b_init(m); enc_id(m, id); b_put(m, pkp, S->length_public_key); }
static void m_p(buf *m, const ident_t *id, const upk_t *u, const uint8_t *mu, size_t l) { b_init(m); enc_id(m, id); enc_upk(m, u); b_put(m, mu, l); }
static void m_u(buf *m, const ident_t *id, const upk_t *u, const sig *sp, const uint8_t *mu, size_t l) {
    b_init(m); enc_id(m, id); enc_upk(m, u); b_put(m, sp->s, sp->n); b_put(m, mu, l);
}

/* User: SetSecretValue + proof of possession on the KGC's nonce */
static void cls_set_secret(kp *x, const ident_t *id, const uint8_t *nonce, sig *pop) {
    buf m; kgen(x); m_pop(&m, id, x->pk, nonce); dsign(pop, x->sk, &m, CTX_CLS_POP); b_free(&m);
}
/* KGC: PartialKeyExtract(msk, id, X, pop, nonce) -> (sk_p, pk_p, sigma_ppk) or failure */
static int cls_partial(const kp *mk, const ident_t *id, const uint8_t *X, const sig *pop, const uint8_t *nonce, kp *p, sig *sppk) {
    buf m; int ok;
    m_pop(&m, id, X, nonce); ok = dverify(X, &m, pop, CTX_CLS_POP); b_free(&m);
    if (!ok) return 0;
    kgen(p); m_ppk(&m, id, X, p->pk); dsign(sppk, mk->sk, &m, CTX_CLS_PPK); b_free(&m);
    return 1;
}
/* User: SetKeys -- checks the KGC binding and key confirmation, outputs (upk, usk) */
static int cls_set_keys(const uint8_t *mpk, const ident_t *id, const kp *x, const kp *p, const sig *sppk, upk_t *u, usk_t *k) {
    buf m; int ok; sig kc;
    m_ppk(&m, id, x->pk, p->pk); ok = dverify(mpk, &m, sppk, CTX_CLS_PPK); b_free(&m);
    if (!ok) return 0;
    m_kc(&m, id, p->pk); dsign(&kc, p->sk, &m, CTX_CLS_KC); ok = dverify(p->pk, &m, &kc, CTX_CLS_KC); b_free(&m); free(kc.s);
    if (!ok) return 0;
    u->X = pcopy(x->pk); u->pkp = pcopy(p->pk); u->sppk = scopy(sppk); upk_hash(u);
    k->x = *x; k->p = *p;
    return 1;
}
static void cls_sign(const usk_t *k, const ident_t *id, const upk_t *u, const uint8_t *mu, size_t l, clsig *o) {
    buf m;
    m_p(&m, id, u, mu, l); dsign(&o->sp, k->p.sk, &m, CTX_CLS_P); b_free(&m);
    m_u(&m, id, u, &o->sp, mu, l); dsign(&o->su, k->x.sk, &m, CTX_CLS_U); b_free(&m);
}
/* ValidateUPK: check (1). Can be done once and cached by the verifier. */
static int cls_validate_upk(const uint8_t *mpk, const ident_t *id, const upk_t *u) {
    buf m; int ok; m_ppk(&m, id, u->X, u->pkp); ok = dverify(mpk, &m, &u->sppk, CTX_CLS_PPK); b_free(&m); return ok;
}
/* Verify(mpk, id, upk, mu, sigma): upk is an INPUT (the registered key), not part of sigma. */
static int cls_verify(const uint8_t *mpk, const ident_t *id, const upk_t *u, const uint8_t *mu, size_t l, const clsig *o, int upk_cached) {
    buf m; int ok;
    if (!upk_cached && !cls_validate_upk(mpk, id, u)) return 0;
    m_p(&m, id, u, mu, l); ok = dverify(u->pkp, &m, &o->sp, CTX_CLS_P); b_free(&m);
    if (!ok) return 0;
    m_u(&m, id, u, &o->sp, mu, l); ok = dverify(u->X, &m, &o->su, CTX_CLS_U); b_free(&m);
    return ok;
}
static void upk_free(upk_t *u) { free(u->X); free(u->pkp); free(u->sppk.s); }
static void clsig_free(clsig *o) { free(o->sp.s); free(o->su.s); }

/* Enroll a fresh honest user end to end */
static void cls_enroll(const kp *mk, const ident_t *id, upk_t *u, usk_t *k) {
    uint8_t nonce[32]; kp x, p; sig pop, sppk;
    OQS_randombytes(nonce, 32);
    cls_set_secret(&x, id, nonce, &pop);
    if (!cls_partial(mk, id, x.pk, &pop, nonce, &p, &sppk)) abort();
    if (!cls_set_keys(mk->pk, id, &x, &p, &sppk, u, k)) abort();
    free(pop.s); free(sppk.s);
}
static void usk_free(usk_t *k) { kfree(&k->x); kfree(&k->p); }

/* ============================ harness ===================================== */
static double now_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }
static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }
static double med(double *v, int n) { qsort(v, n, sizeof *v, cmpd); return n % 2 ? v[n / 2] : 0.5 * (v[n / 2 - 1] + v[n / 2]); }
static int fails = 0, passes = 0;
static void check(int c, const char *what) { if (c) passes++; else { fails++; printf("  FAIL: %s\n", what); } }

#define BENCH(var, setup, op, teardown) do { for (int _i = 0; _i < it; _i++) { setup; double _a = now_us(); op; T[_i] = now_us() - _a; teardown; } var = med(T, it); } while (0)

static void run(const char *alg, int it, int digest) {
    OQS_SIG *s = OQS_SIG_new(alg); if (!s) { printf("%s unavailable\n", alg); return; }
    S = s; UPK_DIGEST = digest;
    ident_t A = { "alice@example.org", 2027 }, B = { "bob@example.org", 2027 }, A2 = { "alice@example.org", 2028 };
    uint8_t mu[64], mu2[64]; for (int i = 0; i < 64; i++) mu[i] = (uint8_t)i; memcpy(mu2, mu, 64); mu2[0] ^= 1;
    printf("== %s [%s]  |pk|=%zu |sk|=%zu |sig|=%zu\n", alg, digest ? "hashed upk" : "full upk", s->length_public_key, s->length_secret_key, s->length_signature);

    kp mk; kgen(&mk);

    /* --------------------------- IBS tests --------------------------- */
    ibs_usk ua, ub; ibs_extract(&mk, &A, &ua); ibs_extract(&mk, &B, &ub);
    ibs_sig Sa; ibs_sign(&ua, &A, mu, 64, &Sa);
    check(ibs_verify(mk.pk, &A, mu, 64, &Sa), "IBS correctness");
    check(!ibs_verify(mk.pk, &B, mu, 64, &Sa), "IBS: wrong identity rejected");
    check(!ibs_verify(mk.pk, &A2, mu, 64, &Sa), "IBS: wrong epoch rejected");
    check(!ibs_verify(mk.pk, &A, mu2, 64, &Sa), "IBS: wrong message rejected");
    { ibs_sig Sb; ibs_sign(&ub, &B, mu, 64, &Sb); check(!ibs_verify(mk.pk, &A, mu, 64, &Sb), "IBS: cross-identity replay rejected"); ibs_sig_free(&Sb); }
    { ibs_sig T2; ibs_sign(&ua, &A, mu, 64, &T2); free(T2.pk); T2.pk = pcopy(ub.u.pk);
      check(!ibs_verify(mk.pk, &A, mu, 64, &T2), "IBS: certificate/key swap rejected"); ibs_sig_free(&T2); }
    size_t ibs_size = s->length_public_key + Sa.cert.n + Sa.s.n;

    /* --------------------------- CLS tests --------------------------- */
    upk_t U; usk_t K; cls_enroll(&mk, &A, &U, &K);
    clsig C; cls_sign(&K, &A, &U, mu, 64, &C);
    check(cls_verify(mk.pk, &A, &U, mu, 64, &C, 0), "CLS correctness");
    check(cls_verify(mk.pk, &A, &U, mu, 64, &C, 1), "CLS correctness (cached upk)");
    check(!cls_verify(mk.pk, &B, &U, mu, 64, &C, 0), "CLS: wrong identity rejected");
    check(!cls_verify(mk.pk, &A2, &U, mu, 64, &C, 0), "CLS: wrong epoch rejected");
    check(!cls_verify(mk.pk, &A, &U, mu2, 64, &C, 0), "CLS: wrong message rejected");

    /* PoP: KGC rejects an enrollment request whose PoP is for another nonce / key */
    { uint8_t n1[32], n2[32]; OQS_randombytes(n1, 32); OQS_randombytes(n2, 32);
      kp x; sig pop, sp; kp p; cls_set_secret(&x, &A, n1, &pop);
      check(!cls_partial(&mk, &A, x.pk, &pop, n2, &p, &sp), "KGC: PoP for stale nonce rejected");
      kp y; kgen(&y);
      check(!cls_partial(&mk, &A, y.pk, &pop, n1, &p, &sp), "KGC: PoP for another key rejected");
      kfree(&x); kfree(&y); free(pop.s); }

    /* Type-I-style key replacement: adversary knows nothing of sk_p, replaces X with its own key,
       keeps (pk_p, sigma_ppk). Check (1) fails because sigma_ppk binds X. */
    { kp xa; kgen(&xa); upk_t R = { pcopy(xa.pk), pcopy(U.pkp), scopy(&U.sppk), {0} }; upk_hash(&R);
      usk_t KR = { xa, K.p };   /* even if it somehow held sk_p, check (1) kills the replaced key */
      clsig F; cls_sign(&KR, &A, &R, mu2, 64, &F);
      check(!cls_verify(mk.pk, &A, &R, mu2, 64, &F, 0), "Type I: replaced X with stale sigma_ppk rejected");
      clsig_free(&F); upk_free(&R); kfree(&xa); }

    /* Type-I adversary that knows x (ExtractSecret) but not sk_p: signs sigma_u, fabricates sigma_p with own key */
    { kp fake; kgen(&fake); clsig F; buf m;
      m_p(&m, &A, &U, mu2, 64); dsign(&F.sp, fake.sk, &m, CTX_CLS_P); b_free(&m);
      m_u(&m, &A, &U, &F.sp, mu2, 64); dsign(&F.su, K.x.sk, &m, CTX_CLS_U); b_free(&m);
      check(!cls_verify(mk.pk, &A, &U, mu2, 64, &F, 0), "Type I: x without sk_p cannot sign");
      clsig_free(&F); kfree(&fake); }

    /* The attack on the ORIGINAL syntax: a KGC (Type II) mints a fresh upk' for the target id and signs.
       Legacy verification that takes upk from the signature accepts; upk-bound verification rejects.      */
    int legacy_accepts, bound_rejects;
    { upk_t U2; usk_t K2; cls_enroll(&mk, &A, &U2, &K2);   /* the KGC runs both roles itself */
      clsig F; cls_sign(&K2, &A, &U2, mu2, 64, &F);
      legacy_accepts = cls_verify(mk.pk, &A, &U2, mu2, 64, &F, 0);   /* = Verify(mpk,id,mu,Sigma) with upk inside Sigma */
      bound_rejects = !cls_verify(mk.pk, &A, &U, mu2, 64, &F, 0);    /* = Verify(mpk,id,upk_registered,mu,sigma)       */
      check(legacy_accepts, "Type II attack: KGC-minted signature accepted by legacy (unbound) verification [expected]");
      check(bound_rejects, "Type II attack: KGC-minted signature rejected under registered upk");
      /* The two KGC-signed tuples for the same (id, epoch) are publicly verifiable evidence of misbehaviour */
      check(cls_validate_upk(mk.pk, &A, &U) && cls_validate_upk(mk.pk, &A, &U2) && memcmp(U.X, U2.X, s->length_public_key) != 0,
            "Accountability: two valid sigma_ppk for one (id,epoch) form a proof of KGC misbehaviour");
      clsig_free(&F); upk_free(&U2); usk_free(&K2); }

    /* Type II knows sk_p: re-signs sigma_p on the same message -> sigma_u no longer matches */
    { clsig F; buf m; m_p(&m, &A, &U, mu, 64); dsign(&F.sp, K.p.sk, &m, CTX_CLS_P); b_free(&m); F.su = scopy(&C.su);
      check(!cls_verify(mk.pk, &A, &U, mu, 64, &F, 0), "Type II: re-randomised sigma_p with old sigma_u rejected (sEUF)");
      clsig_free(&F); }
    /* mix-and-match: sigma_u of another user's signature */
    { upk_t UB; usk_t KB; cls_enroll(&mk, &B, &UB, &KB); clsig CB; cls_sign(&KB, &B, &UB, mu, 64, &CB);
      clsig M = { scopy(&C.sp), scopy(&CB.su) };
      check(!cls_verify(mk.pk, &A, &U, mu, 64, &M, 0), "Mix-and-match sigma_u rejected");
      clsig_free(&M); clsig_free(&CB); upk_free(&UB); usk_free(&KB); }

    size_t cls_sig = C.sp.n + C.su.n, upk_sz = 2 * s->length_public_key + U.sppk.n;
    printf("  sizes: IBS Sigma=%zu | CLS sigma=%zu upk=%zu sigma+upk=%zu usk=%zu\n", ibs_size, cls_sig, upk_sz, cls_sig + upk_sz, 2 * s->length_secret_key);

    /* --------------------------- benchmarks --------------------------- */
    double *T = malloc(sizeof(double) * it);
    double t_kg, t_sg, t_vf, t_iex, t_isg, t_ivf, t_ssv, t_ppk, t_setk, t_csg, t_cvf, t_cvfc, t_val;
    buf mm; m_ibs_sig(&mm, &A, mu, 64); sig tmp;
    BENCH(t_kg, kp k, kgen(&k), kfree(&k));
    BENCH(t_sg, , dsign(&tmp, mk.sk, &mm, CTX_IBS_SIG), free(tmp.s));
    dsign(&tmp, mk.sk, &mm, CTX_IBS_SIG);
    BENCH(t_vf, , if (!dverify(mk.pk, &mm, &tmp, CTX_IBS_SIG)) abort(), );
    free(tmp.s); b_free(&mm);
    BENCH(t_iex, ibs_usk e, ibs_extract(&mk, &A, &e), (kfree(&e.u), free(e.cert.s)));
    BENCH(t_isg, ibs_sig g, ibs_sign(&ua, &A, mu, 64, &g), ibs_sig_free(&g));
    BENCH(t_ivf, , if (!ibs_verify(mk.pk, &A, mu, 64, &Sa)) abort(), );
    uint8_t nonce[32]; OQS_randombytes(nonce, 32);
    BENCH(t_ssv, kp x; sig pop, cls_set_secret(&x, &A, nonce, &pop), (kfree(&x), free(pop.s)));
    { kp x; sig pop; cls_set_secret(&x, &A, nonce, &pop);
      BENCH(t_ppk, kp p; sig sp, if (!cls_partial(&mk, &A, x.pk, &pop, nonce, &p, &sp)) abort(), (kfree(&p), free(sp.s)));
      kp p; sig sp; cls_partial(&mk, &A, x.pk, &pop, nonce, &p, &sp);
      BENCH(t_setk, upk_t u; usk_t k, if (!cls_set_keys(mk.pk, &A, &x, &p, &sp, &u, &k)) abort(), upk_free(&u));
      kfree(&x); kfree(&p); free(pop.s); free(sp.s); }
    BENCH(t_csg, clsig g, cls_sign(&K, &A, &U, mu, 64, &g), clsig_free(&g));
    BENCH(t_cvf, , if (!cls_verify(mk.pk, &A, &U, mu, 64, &C, 0)) abort(), );
    BENCH(t_cvfc, , if (!cls_verify(mk.pk, &A, &U, mu, 64, &C, 1)) abort(), );
    BENCH(t_val, , if (!cls_validate_upk(mk.pk, &A, &U)) abort(), );
    printf("  median us (n=%d): MLDSA KeyGen %.1f Sign %.1f Verify %.1f | IBS Extract %.1f Sign %.1f Verify %.1f |"
           " CLS SetSecret+PoP %.1f PartialKey %.1f SetKeys %.1f Sign %.1f Verify %.1f Verify(cached) %.1f ValidateUPK %.1f\n",
           it, t_kg, t_sg, t_vf, t_iex, t_isg, t_ivf, t_ssv, t_ppk, t_setk, t_csg, t_cvf, t_cvfc, t_val);
    printf("CSV,%s,%d,%zu,%zu,%zu,%zu,%zu,%zu,%zu,%zu,%.1f,%.1f,%.1f,%.1f,%.1f,%.1f,%.1f,%.1f,%.1f,%.1f,%.1f,%.1f,%.1f,%d,%d\n",
           alg, digest, s->length_public_key, s->length_secret_key, s->length_signature, ibs_size, cls_sig, upk_sz, cls_sig + upk_sz, 2 * s->length_secret_key,
           t_kg, t_sg, t_vf, t_iex, t_isg, t_ivf, t_ssv, t_ppk, t_setk, t_csg, t_cvf, t_cvfc, t_val, legacy_accepts, bound_rejects);
    free(T);
    clsig_free(&C); upk_free(&U); usk_free(&K); ibs_sig_free(&Sa);
    kfree(&ua.u); free(ua.cert.s); kfree(&ub.u); free(ub.cert.s); kfree(&mk);
    OQS_SIG_free(s);
}

int main(int argc, char **argv) {
    int it = argc > 1 ? atoi(argv[1]) : 1000;
    OQS_init();
    printf("liboqs %s\n", OQS_version());
    const char *algs[3] = { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" };
    for (int d = 0; d < 2; d++) for (int i = 0; i < 3; i++) run(algs[i], it, d);
    printf("\n%s: %d checks passed, %d failed\n", fails ? "FAILURE" : "ALL CHECKS PASSED", passes, fails);
    OQS_destroy();
    return fails != 0;
}
