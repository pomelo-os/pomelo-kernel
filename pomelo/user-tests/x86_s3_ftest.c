typedef long i64;
static i64 sc(i64 n,i64 a,i64 b,i64 c){i64 r;__asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c):"rcx","r11","memory");return r;}
static void out(const char*s){long n=0;while(s[n])n++;sc(1,1,(i64)s,n);}
static void wfile(const char*p,const char*s){i64 fd=sc(2,(i64)p,1,0);long n=0;while(s[n])n++;i64 r=sc(1,fd,(i64)s,n);out(p);out(r==n?" ok\n":" write FAILED\n");sc(3,fd,0,0);}
static void num(char*b,unsigned long v){char t[24];int n=0,k=0;if(!v)t[n++]='0';while(v){t[n++]='0'+v%10;v/=10;}while(n)b[k++]=t[--n];b[k]=0;}
void _start_c(void){
  for(int cyc=1;cyc<=2;cyc++){
    long ts[2];sc(228,0,(i64)ts,0);char b[24];num(b,ts[0]+3);
    out("S3TEST cycle ");out(cyc==1?"1":"2");out("\n");
    wfile("/sys/class/rtc/rtc0/wakealarm","0");
    wfile("/sys/class/rtc/rtc0/wakealarm",b);
    wfile("/sys/power/state","mem");
    long t2[2];sc(228,0,(i64)t2,0);
    out("S3TEST resumed\n");
  }
  out("S3TEST DONE\n");sc(231,0,0,0);
}
__asm__(".global _start\n_start:\n and $-16,%rsp\n call _start_c\n");
