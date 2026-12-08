// Tiny RV32IMC user-mode emulator for running no_std test binaries (ELF32 LE, PT_LOAD only).
// ecall: a7=0 exit(a0), a7=1 putchar(a0). Reports min sp (stack high-water) on exit via stderr.
// usage: rv32emu file.elf [a0 [max_insns]]     exit code = test's exit code (99 = trap/illegal/timeout)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#define RAM_BASE 0x80000000u
#define RAM_SIZE (32u<<20)
static uint8_t *ram; static uint32_t x[32], pc;
static uint32_t minsp = 0xFFFFFFFFu, stack_top;
static inline uint8_t *at(uint32_t a, uint32_t n){
  if (a < RAM_BASE || (uint64_t)a + n > (uint64_t)RAM_BASE + RAM_SIZE){ fprintf(stderr,"TRAP: bad access %08x pc=%08x\n",a,pc); exit(99);} return ram + (a-RAM_BASE);}
static uint32_t rd32m(uint32_t a){uint32_t v;memcpy(&v,at(a,4),4);return v;}
static uint32_t sx(uint32_t v,int b){return (uint32_t)((int32_t)(v<<(32-b))>>(32-b));}
static uint32_t eR(uint32_t f7,uint32_t rs2,uint32_t rs1,uint32_t f3,uint32_t rd,uint32_t op){return f7<<25|rs2<<20|rs1<<15|f3<<12|rd<<7|op;}
static uint32_t eI(int32_t im,uint32_t rs1,uint32_t f3,uint32_t rd,uint32_t op){return ((uint32_t)im&0xfff)<<20|rs1<<15|f3<<12|rd<<7|op;}
static uint32_t eS(int32_t im,uint32_t rs2,uint32_t rs1,uint32_t f3){uint32_t i=(uint32_t)im;return (i>>5&0x7f)<<25|rs2<<20|rs1<<15|f3<<12|(i&0x1f)<<7|0x23;}
static uint32_t eB(int32_t im,uint32_t rs2,uint32_t rs1,uint32_t f3){uint32_t i=(uint32_t)im;return (i>>12&1)<<31|(i>>5&0x3f)<<25|rs2<<20|rs1<<15|f3<<12|(i>>1&0xf)<<8|(i>>11&1)<<7|0x63;}
static uint32_t eJ(int32_t im,uint32_t rd){uint32_t i=(uint32_t)im;return (i>>20&1)<<31|(i>>1&0x3ff)<<21|(i>>11&1)<<20|(i>>12&0xff)<<12|rd<<7|0x6f;}
static uint32_t bits(uint32_t v,int hi,int lo){return v>>lo&((1u<<(hi-lo+1))-1);}
static uint32_t expand(uint32_t c){
  uint32_t f3=c>>13&7, q=c&3, rd=bits(c,11,7), rs2=bits(c,6,2), rdp=bits(c,4,2)+8, rs1p=bits(c,9,7)+8;
  if(c==0) {fprintf(stderr,"TRAP: illegal 0000 pc=%08x\n",pc);exit(99);}
  if(q==0){
    uint32_t lwoff=bits(c,12,10)<<3|bits(c,6,6)<<2|bits(c,5,5)<<6;
    if(f3==0){uint32_t n=bits(c,12,11)<<4|bits(c,10,7)<<6|bits(c,6,6)<<2|bits(c,5,5)<<3; return eI(n,2,0,rdp,0x13);}
    if(f3==2) return eI(lwoff,rs1p,2,rdp,0x03);
    if(f3==6) return eS(lwoff,rdp,rs1p,2);
  } else if(q==1){
    int32_t imm=(int32_t)sx(bits(c,12,12)<<5|rs2,6);
    uint32_t jo=sx(bits(c,12,12)<<11|bits(c,11,11)<<4|bits(c,10,9)<<8|bits(c,8,8)<<10|bits(c,7,7)<<6|bits(c,6,6)<<7|bits(c,5,3)<<1|bits(c,2,2)<<5,12);
    switch(f3){
    case 0: return eI(imm,rd,0,rd,0x13);
    case 1: return eJ((int32_t)jo,1);
    case 2: return eI(imm,0,0,rd,0x13);
    case 3: if(rd==2){int32_t n=(int32_t)sx(bits(c,12,12)<<9|bits(c,6,6)<<4|bits(c,5,5)<<6|bits(c,4,3)<<7|bits(c,2,2)<<5,10); return eI(n,2,0,2,0x13);}
            return (sx(bits(c,12,12)<<5|rs2,6)<<12)&0xfffff000u|rd<<7|0x37;
    case 4: { uint32_t sh=bits(c,12,12)<<5|rs2;
      switch(bits(c,11,10)){
      case 0: return eR(0,sh,rs1p,5,rs1p,0x13);
      case 1: return eR(0x20,sh,rs1p,5,rs1p,0x13);
      case 2: return eI(imm,rs1p,7,rs1p,0x13);
      default:{ uint32_t r=bits(c,6,2)&7; r=rdp; uint32_t k=bits(c,6,5);
        static const uint32_t f3s[4]={0,4,6,7}; return eR(k==0?0x20:0,r,rs1p,f3s[k],rs1p,0x33);} } }
    case 5: return eJ((int32_t)jo,0);
    case 6: case 7:{ int32_t o=(int32_t)sx(bits(c,12,12)<<8|bits(c,11,10)<<3|bits(c,6,5)<<6|bits(c,4,3)<<1|bits(c,2,2)<<5,9); return eB(o,0,rs1p,f3==6?0:1);} }
  } else {
    switch(f3){
    case 0: return eR(0,bits(c,12,12)<<5|rs2,rd,1,rd,0x13);
    case 2: return eI(bits(c,12,12)<<5|bits(c,6,4)<<2|bits(c,3,2)<<6,2,2,rd,0x03);
    case 4: if(!bits(c,12,12)){ if(rs2==0) return eI(0,rd,0,0,0x67); return eR(0,rs2,0,0,rd,0x33);}
            if(rs2==0&&rd==0) return 0x00100073; if(rs2==0) return eI(0,rd,0,1,0x67); return eR(0,rs2,rd,0,rd,0x33);
    case 6: return eS(bits(c,12,9)<<2|bits(c,8,7)<<6,rs2,2,2);
    }
  }
  fprintf(stderr,"TRAP: unsupported compressed %04x pc=%08x\n",c,pc); exit(99);
}
int main(int argc,char**argv){
  if(argc<2){fprintf(stderr,"usage\n");return 98;}
  ram=calloc(1,RAM_SIZE);
  FILE*f=fopen(argv[1],"rb"); if(!f){perror("open");return 98;}
  fseek(f,0,SEEK_END); long n=ftell(f); fseek(f,0,SEEK_SET); uint8_t*e=malloc(n); if(fread(e,1,n,f)!=(size_t)n)return 98;
  uint32_t phoff=*(uint32_t*)(e+28); uint16_t phentsz=*(uint16_t*)(e+42), phnum=*(uint16_t*)(e+44); pc=*(uint32_t*)(e+24);
  for(int i=0;i<phnum;i++){uint8_t*p=e+phoff+i*phentsz; if(*(uint32_t*)p!=1)continue;
    uint32_t off=*(uint32_t*)(p+4),va=*(uint32_t*)(p+8),fsz=*(uint32_t*)(p+16); memcpy(at(va,fsz?fsz:1),e+off,fsz);}
  stack_top=RAM_BASE+RAM_SIZE; x[2]=stack_top; x[10]=argc>2?strtoul(argv[2],0,0):0;
  uint64_t max=argc>3?strtoull(argv[3],0,0):2000000000ull, cnt=0; minsp=x[2];
  for(;;){
    if(++cnt>max){fprintf(stderr,"TRAP: instruction budget exceeded\n");return 99;}
    uint32_t i=*(uint16_t*)at(pc,2), len=2, ins;
    if((i&3)==3){ins=rd32m(pc);len=4;} else ins=expand(i);
    uint32_t op=ins&0x7f, rd=ins>>7&31, f3=ins>>12&7, rs1=ins>>15&31, rs2=ins>>20&31, f7=ins>>25, npc=pc+len, a=x[rs1], b=x[rs2], r=0; int wr=1;
    int32_t iI=(int32_t)ins>>20;
    switch(op){
    case 0x37: r=ins&0xfffff000u;break;
    case 0x17: r=pc+(ins&0xfffff000u);break;
    case 0x6f:{uint32_t o=sx((ins>>31)<<20|(ins>>12&0xff)<<12|(ins>>20&1)<<11|(ins>>21&0x3ff)<<1,21); r=npc; npc=pc+o;}break;
    case 0x67: r=npc; npc=(a+(uint32_t)iI)&~1u;break;
    case 0x63:{uint32_t o=sx((ins>>31)<<12|(ins>>7&1)<<11|(ins>>25&0x3f)<<5|(ins>>8&0xf)<<1,13); int t=0;
      switch(f3){case 0:t=a==b;break;case 1:t=a!=b;break;case 4:t=(int32_t)a<(int32_t)b;break;case 5:t=(int32_t)a>=(int32_t)b;break;case 6:t=a<b;break;case 7:t=a>=b;break;default:goto ill;}
      if(t)npc=pc+o; wr=0;}break;
    case 0x03:{uint32_t ad=a+(uint32_t)iI; switch(f3){
      case 0:r=sx(*at(ad,1),8);break;case 1:{uint16_t v;memcpy(&v,at(ad,2),2);r=sx(v,16);}break;case 2:memcpy(&r,at(ad,4),4);break;
      case 4:r=*at(ad,1);break;case 5:{uint16_t v;memcpy(&v,at(ad,2),2);r=v;}break;default:goto ill;}}break;
    case 0x23:{uint32_t ad=a+sx((ins>>25)<<5|(ins>>7&31),12); switch(f3){case 0:*at(ad,1)=b;break;case 1:{uint16_t v=b;memcpy(at(ad,2),&v,2);}break;case 2:memcpy(at(ad,4),&b,4);break;default:goto ill;} wr=0;}break;
    case 0x13:{uint32_t im=(uint32_t)iI, sh=im&31; switch(f3){
      case 0:r=a+im;break;case 2:r=(int32_t)a<(int32_t)im;break;case 3:r=a<im;break;case 4:r=a^im;break;case 6:r=a|im;break;case 7:r=a&im;break;
      case 1:r=a<<sh;break;case 5:r=(ins>>30&1)?(uint32_t)((int32_t)a>>sh):a>>sh;break;}}break;
    case 0x33: if(f7==1){ int64_t sa=(int32_t)a,sb=(int32_t)b; switch(f3){
        case 0:r=a*b;break;case 1:r=(uint32_t)((sa*sb)>>32);break;case 2:r=(uint32_t)((sa*(int64_t)b)>>32);break;case 3:r=(uint32_t)(((uint64_t)a*b)>>32);break;
        case 4:r=b==0?~0u:((int32_t)a==INT32_MIN&&(int32_t)b==-1)?a:(uint32_t)((int32_t)a/(int32_t)b);break;
        case 5:r=b==0?~0u:a/b;break;
        case 6:r=b==0?a:((int32_t)a==INT32_MIN&&(int32_t)b==-1)?0:(uint32_t)((int32_t)a%(int32_t)b);break;
        case 7:r=b==0?a:a%b;break;}
      } else switch(f3){
        case 0:r=(f7&0x20)?a-b:a+b;break;case 1:r=a<<(b&31);break;case 2:r=(int32_t)a<(int32_t)b;break;case 3:r=a<b;break;case 4:r=a^b;break;
        case 5:r=(f7&0x20)?(uint32_t)((int32_t)a>>(b&31)):a>>(b&31);break;case 6:r=a|b;break;case 7:r=a&b;break;}
      break;
    case 0x0f: wr=0;break;
    case 0x73:
      if(f3==0){ if(ins==0x00100073){fprintf(stderr,"TRAP: ebreak pc=%08x\n",pc);return 99;}
        if(x[17]==0){fprintf(stderr,"MINSP %u\n",stack_top-minsp);fflush(stdout);return x[10];} if(x[17]==1){putchar(x[10]);} wr=0;}
      else { r=0; /* csr: read as 0, writes ignored */ }
      break;
    default: goto ill;}
    if(wr&&rd){x[rd]=r; if(rd==2&&r<minsp)minsp=r;}
    x[0]=0; pc=npc; continue;
    ill: fprintf(stderr,"TRAP: illegal insn %08x pc=%08x\n",ins,pc); return 99;
  }
}
