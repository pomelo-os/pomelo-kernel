// Synthetic quantised GEMV stream benchmark (PROXY, not a model): Q4_0-like blocks
// (32 int4 weights packed in 16 bytes + fp16 scale = 18 bytes, padded to 20 w/ fp32 scale? we use 16B quants + 4B fp32 scale = 20B)
// x int8 activations, VNNI (AVX512-VNNI) / AVX2 / scalar. Streams a mmap'ed buffer; threads split rows.
// usage: gemvbench [-s GiB] [-t threads] [-f file|-a] [-c cpulist-stride] [-p] [-H] [-n iters] [-b dispatch]
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sched.h>
#include <time.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <immintrin.h>
#include <math.h>
#include <cpuid.h>
#include <sys/resource.h>
#define BLK 20
#define QK 32
static uint8_t *W; static size_t NBLK; static int NT, ITERS=3, ISA; static int8_t X[QK*4096]; static int pin_stride=0; static const char*cpulist=0;
static volatile int sink; static pthread_barrier_t bar;
static double now(){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec*1e-9;}
__attribute__((target("avx512f,avx512bw,avx512vnni,avx512vl")))
static int32_t k512(const uint8_t*w,size_t nb,const int8_t*x){
  __m512i acc=_mm512_setzero_si512(); const __m128i m=_mm_set1_epi8(0xF);
  float tot=0; 
  for(size_t i=0;i+1<=nb;i++){
    const uint8_t*b=w+i*BLK; __m128i q=_mm_loadu_si128((const __m128i*)b);
    __m128i lo=_mm_and_si128(q,m), hi=_mm_and_si128(_mm_srli_epi16(q,4),m);
    __m256i v=_mm256_set_m128i(hi,lo);
    __m256i xv=_mm256_loadu_si256((const __m256i*)(x+(i&63)*QK));
    __m512i a=_mm512_zextsi256_si512(v), c=_mm512_zextsi256_si512(xv);
    acc=_mm512_dpbusd_epi32(_mm512_setzero_si512(),a,c);
    float s; memcpy(&s,b+16,4); tot+=s*(float)_mm512_reduce_add_epi32(acc);
  } return (int32_t)tot;}
__attribute__((target("avx512f,avx512bw,avx512vnni,avx512vl")))
static int32_t k512w(const uint8_t*w,size_t nb,const int8_t*x){ // 2 blocks per 512-bit op: process pairs
  __m512i acc=_mm512_setzero_si512(); const __m256i m=_mm256_set1_epi8(0xF); float tot=0;
  for(size_t i=0;i+2<=nb;i+=2){
    const uint8_t*b0=w+i*BLK,*b1=b0+BLK;
    __m128i q0=_mm_loadu_si128((const __m128i*)b0),q1=_mm_loadu_si128((const __m128i*)b1);
    __m256i q=_mm256_set_m128i(q1,q0); // 32 bytes
    __m256i lo=_mm256_and_si256(q,m), hi=_mm256_and_si256(_mm256_srli_epi16(q,4),m);
    __m512i a=_mm512_inserti64x4(_mm512_castsi256_si512(lo),hi,1);
    __m512i xv=_mm512_loadu_si512((const void*)(x+(i&63)*QK));
    __m512i d=_mm512_dpbusd_epi32(_mm512_setzero_si512(),a,xv); acc=_mm512_add_epi32(acc,d);
    float s0,s1; memcpy(&s0,b0+16,4); memcpy(&s1,b1+16,4); tot+=(s0+s1);
  } return (int32_t)(tot+_mm512_reduce_add_epi32(acc));}
__attribute__((target("avx2")))
static int32_t k256(const uint8_t*w,size_t nb,const int8_t*x){
  __m256i acc=_mm256_setzero_si256(); const __m128i m=_mm_set1_epi8(0xF); const __m256i one=_mm256_set1_epi16(1); float tot=0;
  for(size_t i=0;i<nb;i++){ const uint8_t*b=w+i*BLK; __m128i q=_mm_loadu_si128((const __m128i*)b);
    __m128i lo=_mm_and_si128(q,m),hi=_mm_and_si128(_mm_srli_epi16(q,4),m); __m256i v=_mm256_set_m128i(hi,lo);
    __m256i xv=_mm256_loadu_si256((const __m256i*)(x+(i&63)*QK));
    __m256i p=_mm256_madd_epi16(_mm256_maddubs_epi16(v,xv),one); acc=_mm256_add_epi32(acc,p);
    float s; memcpy(&s,b+16,4); tot+=s;}
  int32_t t[8]; _mm256_storeu_si256((__m256i*)t,acc); int32_t r=0; for(int i=0;i<8;i++) r+=t[i]; return r+(int32_t)tot;}
static int32_t kscalar(const uint8_t*w,size_t nb,const int8_t*x){ int32_t r=0; for(size_t i=0;i<nb;i++){const uint8_t*b=w+i*BLK;int s=0;for(int j=0;j<16;j++){s+=(b[j]&15)*x[(i&63)*QK+j]+(b[j]>>4)*x[(i&63)*QK+16+j];} r+=s;} return r;}
static int32_t kern(const uint8_t*w,size_t nb,const int8_t*x){ return ISA==512?k512w(w,nb,x):ISA==256?k256(w,nb,x):kscalar(w,nb,x);} 
static int cpu_for(int t){ // map thread index -> cpu via cpulist (comma list) else none
  if(!cpulist) return -1; int n=0,arr[512]; const char*p=cpulist; while(*p&&n<512){ arr[n++]=atoi(p); while(*p&&*p!=',')p++; if(*p)p++;} return arr[t%n]; }
static void*worker(void*a){ long t=(long)a; int c=cpu_for(t); if(c>=0){cpu_set_t s;CPU_ZERO(&s);CPU_SET(c,&s);sched_setaffinity(0,sizeof s,&s);} 
  size_t per=NBLK/NT, lo=t*per, hi=(t==NT-1)?NBLK:lo+per; int32_t r=0;
  for(int it=0;it<ITERS+1;it++){ pthread_barrier_wait(&bar); r+=kern(W+lo*BLK,hi-lo,X); pthread_barrier_wait(&bar);} sink+=r; return 0; }
int main(int argc,char**argv){
  double gib=1; NT=1; const char*file=0; int hp=0,pop=0,lock=0; int o;
  while((o=getopt(argc,argv,"s:t:f:c:n:b:HPL"))!=-1) switch(o){case 's':gib=atof(optarg);break;case 't':NT=atoi(optarg);break;case 'f':file=optarg;break;case 'c':cpulist=optarg;break;case 'n':ITERS=atoi(optarg);break;case 'b':ISA=atoi(optarg);break;case 'H':hp=1;break;case 'P':pop=1;break;case 'L':lock=1;break;}
  unsigned a,b,c,d; __cpuid_count(7,0,a,b,c,d); int avx512=(b>>16&1)&&(b>>30&1)&&(c>>11&1); int avx2=b>>5&1;
  unsigned long xc=0; { unsigned ea,ed; __asm__ volatile("xgetbv":"=a"(ea),"=d"(ed):"c"(0)); xc=ea; }
  if(!ISA) ISA=(avx512&&(xc&0xE0)==0xE0)?512:(avx2&&(xc&6)==6)?256:0;
  size_t bytes=(size_t)(gib*1073741824.0); NBLK=bytes/BLK; bytes=NBLK*BLK; size_t map=(bytes+(2<<20)-1)&~((size_t)(2<<20)-1);
  for(int i=0;i<(int)sizeof X;i++) X[i]=(int8_t)(i*7-100);
  double t0=now(); long faults0; struct rusage ru; getrusage(RUSAGE_SELF,&ru); faults0=ru.ru_minflt;
  int flags=MAP_PRIVATE|(pop?MAP_POPULATE:0);
  if(file){ int fd=open(file,O_RDONLY); if(fd<0){perror("open");return 1;} W=mmap(0,map,PROT_READ,flags,fd,0); }
  else { W=mmap(0,map+(2<<20),PROT_READ|PROT_WRITE,flags|MAP_ANONYMOUS,-1,0); W=(uint8_t*)(((uintptr_t)W+(2<<20)-1)&~(uintptr_t)((2<<20)-1)); }
  if(W==MAP_FAILED){perror("mmap");return 1;}
  if(hp) madvise(W,map,MADV_HUGEPAGE);
  if(lock && mlock(W,bytes)) perror("mlock");
  if(!file){ // fill (first touch) in parallel-ish: single thread, report
    double f0=now(); for(size_t i=0;i<bytes;i+=4096) W[i]=(uint8_t)i; for(size_t i=0;i<NBLK;i++){ /* scales as 1.0f */ float s=1.0f; memcpy(W+i*BLK+16,&s,4);} printf("fill(first-touch+init) %.3fs\n",now()-f0); }
  getrusage(RUSAGE_SELF,&ru);
  double ft=now()-t0; printf("setup %.3fs minflt=%ld isa=%s threads=%d size=%.2fGiB %s\n",ft,ru.ru_minflt-faults0,ISA==512?"avx512vnni":ISA==256?"avx2":"scalar",NT,bytes/1073741824.0,file?"file":"anon");
  pthread_barrier_init(&bar,0,NT+1); pthread_t th[256]; for(long i=0;i<NT;i++) pthread_create(&th[i],0,worker,(void*)i);
  double best=1e9,sum=0,tt[64]; getrusage(RUSAGE_SELF,&ru); long mf=ru.ru_minflt;
  for(int it=0;it<ITERS+1;it++){ pthread_barrier_wait(&bar); double s=now(); pthread_barrier_wait(&bar); double e=now()-s; if(it==0){printf("pass0 (cold) %.3fs %.2f GB/s\n",e,bytes/e/1e9);continue;} tt[it-1]=e; if(e<best)best=e; sum+=e; }
  for(int i=0;i<NT;i++) pthread_join(th[i],0); getrusage(RUSAGE_SELF,&ru);
  double mean=sum/ITERS,var=0; for(int i=0;i<ITERS;i++)var+=(tt[i]-mean)*(tt[i]-mean);
  printf("RESULT warm best=%.4fs mean=%.4fs sd=%.4fs  %.2f GB/s (best)  synthetic_tok/s=%.2f  minflt_during=%ld\n",best,mean,sqrt(var/ITERS),bytes/best/1e9,1.0/best,ru.ru_minflt-mf);
  return 0; }
