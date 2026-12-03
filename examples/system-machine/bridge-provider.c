/* Independent SysV client and provider. Its declarations are ordinary C ABI declarations. */
#include <stdint.h>
#include <stddef.h>

typedef struct { uint64_t x, y; } Pair;
typedef struct { double d; uint64_t n; } Mixed;
typedef struct __attribute__((aligned(16))) { uint64_t n; } Padded;
typedef struct { Pair pair; uint8_t tag[8]; } Box;
typedef struct __attribute__((packed)) { uint8_t tag; uint64_t n; } PackedWord;
typedef uint64_t V128 __attribute__((vector_size(16)));
typedef Pair (*Transform)(Pair);
_Static_assert(sizeof(Pair)==16 && _Alignof(Pair)==8, "Pair");
_Static_assert(sizeof(Mixed)==16 && offsetof(Mixed,n)==8, "mixed register classes");
_Static_assert(sizeof(Box)==24 && offsetof(Box,tag)==16, "sret and inline array");
_Static_assert(sizeof(PackedWord)==9 && offsetof(PackedWord,n)==1, "unaligned field");
_Static_assert(sizeof(Padded)==16 && _Alignof(Padded)==16, "second eightbyte is only tail padding");

extern Box bridge_box(Box);
extern Pair bridge_swap(Pair);
extern uint64_t bridge_update(uint64_t *, const uint64_t *);
extern uint64_t bridge_saved_probe(void);
static Transform callback;
static Transform retired;

Pair owner_run(Transform fn, Pair p) {
    callback=fn;
    Pair result=callback(p);
    /* The zero pair requests the deliberately non-conforming expiry fixture. */
    retired=(p.x==0 && p.y==0) ? callback : 0;
    callback=0;
    return result;
}

uint64_t owner_expired(void) {
    return retired((Pair){3,4}).x;
}

Mixed owner_mix(Mixed m) {
    return (Mixed){m.d+1.5, m.n+18};
}

V128 owner_vector(V128 v) {
    return (V128){v[1]+1, v[0]+3};
}

uint64_t owner_rw(uint64_t *p) {
    *p+=7;
    return *p;
}

Box owner_wide(int8_t i8, uint16_t u16, int32_t i32, uint64_t u64, uint8_t u8,
               uint16_t second, Pair p, uint64_t high, double d, float f, Mixed m, V128 v) {
    int pass=i8==-17 && u16==65530 && i32==-2147483647 && u64==4294967311u &&
             u8==249 && second==303 && p.x==13 && p.y==14 && high==9000000001u &&
             d==1.0 && f==2.0f && m.d==2.5 && m.n==41 && v[0]==11 && v[1]==22;
    return (Box){{pass ? high+u64 : 0, p.x+p.y},{0,0,0,0,0,0,0,249}};
}

uint64_t owner_packed(PackedWord word) {
    return word.tag+word.n;
}

Padded owner_padding(Padded p,uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e) {
    return (Padded){p.n+a+b+c+d+e};
}

uint64_t owner_pressure(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,Pair pair,uint64_t tail,
                        double x0,double x1,double x2,double x3,double x4,double x5,double x6,double x7,
                        double spill,V128 on_stack) {
    return a+b+c+d+e+tail==22 && pair.x==61 && pair.y==63 && x0+x1+x2+x3+x4+x5+x6+x7==20.0 &&
           spill==1.0 && on_stack[0]==23 && on_stack[1]==14;
}

uint64_t owner_widths(uint8_t a,int8_t b,uint16_t c,int16_t d,uint32_t e,int32_t f,
                      uint64_t g,int64_t h,size_t i,ptrdiff_t j) {
    return a==255 && b==-127 && c==65535 && d==-32767 && e==UINT32_MAX && f==-2147483647 &&
           g==4294967311ull && h==-4294967311ll && i==9000000001ull && j==-9000000001ll;
}

uint64_t owner_overlap(void) {
    uint64_t slot=1;
    return bridge_update(&slot,&slot);
}

uint64_t owner_probe(void) {
    Box b={{0x12345678901,72},{3,7,1,9,2,5,4,6}};
    Box from=bridge_box(b);
    Pair swap=bridge_swap((Pair){41,1});
    uint64_t slot=48, inc=3;
    return bridge_update(&slot,&inc)==51 && slot==51 && from.pair.x==b.pair.x && from.pair.y==72 && from.tag[7]==6 &&
           swap.x==2 && swap.y==41 && bridge_saved_probe();
}
