#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

/*
 * Phase 8 experiment (NOT part of the shipped binary): would an exact-match
 * verdict cache make inspection measurably faster?
 *
 * Cache design tested: direct-mapped, 4096 entries, FNV-1a 64-bit digest of the RAW command,
 * and a hit requires digest AND length AND a full memcmp of the stored text, so a hash
 * collision can never return another command's verdict. Only commands that were allowed
 * with score 0 are stored. The rule set is immutable while the server runs, so there is no
 * stale-policy case to invalidate; reloading rules would mean clearing the table.
 *
 *   make cache-experiment        (run from the project root)
 */
#include "aho_corasick.h"
#include "rules.h"
#include "server.h"
#include "../tests/corpus.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct { uint64_t h; size_t len; char text[256]; size_t clen; char canon[256]; int used; } Ent;
#define NE 4096
static Ent cache[NE];

static uint64_t fnv(const char *s, size_t n){ uint64_t h=1469598103934665603ull; while(n--){h^=(unsigned char)*s++;h*=1099511628211ull;} return h; }
static uint64_t now_ns(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return (uint64_t)t.tv_sec*1000000000ull+(uint64_t)t.tv_nsec; }
static int cmp(const void*a,const void*b){uint64_t x=*(const uint64_t*)a,y=*(const uint64_t*)b;return x<y?-1:x>y;}

int main(void){
  AhoCorasickAutomaton *ac=ac_init(); RulesStats rs={0,0,0};
  rules_load_dir(ac,"rules",&rs); ac_build_failure_links(ac);
  static CageVerdict v; static char outcanon[4096];
  CagePolicy p; memset(&p,0,sizeof p); p.rules=ac;
  int rounds=2000; size_t N=N_BENIGN, n=0, i; int r;
  uint64_t *s1=malloc(rounds*N*8), *s2=malloc(rounds*N*8);
  volatile size_t sink=0;
  /* uncached */
  for(r=0;r<rounds;r++) for(i=0;i<N;i++){ uint64_t t0=now_ns(); cage_inspect_policy(&p,BENIGN[i],strlen(BENIGN[i]),false,&v); uint64_t t1=now_ns(); s1[n++]=t1-t0; sink+=v.deny; }
  qsort(s1,n,8,cmp);
  /* cached: key = raw text; value = canonical for allowed zero-score commands */
  n=0; size_t hits=0;
  for(r=0;r<rounds;r++) for(i=0;i<N;i++){
    const char*c=BENIGN[i]; size_t l=strlen(c);
    uint64_t t0=now_ns();
    uint64_t h=fnv(c,l); Ent*e=&cache[h%NE];
    if(e->used && e->h==h && e->len==l && memcmp(e->text,c,l)==0){ memcpy(outcanon,e->canon,e->clen+1); hits++; sink+=e->clen; }
    else { cage_inspect_policy(&p,c,l,false,&v);
      if(!v.deny && v.score==0 && l<256 && strlen(v.canonical)<256){ e->used=1;e->h=h;e->len=l;memcpy(e->text,c,l);e->clen=strlen(v.canonical);memcpy(e->canon,v.canonical,e->clen+1);} }
    uint64_t t1=now_ns(); s2[n++]=t1-t0; }
  qsort(s2,n,8,cmp);
  printf("benign corpus %zu cmds x %d rounds; cache hits %zu/%zu\n",N,rounds,hits,n);
  printf("uncached: p50 %.3f us  p95 %.3f  p99 %.3f  max %.3f\n",s1[n/2]/1e3,s1[n*95/100]/1e3,s1[n*99/100]/1e3,s1[n-1]/1e3);
  printf("cached  : p50 %.3f us  p95 %.3f  p99 %.3f  max %.3f\n",s2[n/2]/1e3,s2[n*95/100]/1e3,s2[n*99/100]/1e3,s2[n-1]/1e3);
  return (int)(sink&0);
}
