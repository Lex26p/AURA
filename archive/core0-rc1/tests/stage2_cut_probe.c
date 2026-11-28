/* Direct SysV call into the linked Core0 bpErrorTag ET_RELs. Test process only. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern uint32_t evaluate(uint32_t *mem, uint32_t form, uint32_t tag)
    __asm__("aura_f_6e61746976654261636b656e64_696d706c_62704572726f72546167");

static uint32_t read_word(FILE *source) {
    uint32_t value;
    if (fread(&value, sizeof(value), 1, source) != 1) exit(2);
    return value;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    FILE *source = fopen(argv[1], "rb");
    if (!source) return 2;
    uint32_t words = read_word(source), header = read_word(source), pool = read_word(source);
    uint32_t scratch = read_word(source), strings = read_word(source), cases = read_word(source);
    size_t page = (size_t)sysconf(_SC_PAGESIZE), size = (size_t)words * sizeof(uint32_t);
    if (sizeof(size_t) != 8 || page != 4096 || size < page || pool >= words ||
        scratch + 2 >= header || header + 4ULL * (strings + 3ULL) >= pool) return 2;
    uint32_t *mem = mmap(NULL, size, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return 2;
    mem[header+4] = 6; /* NIL handle 1. Every following handle holds one string. */
    for (uint32_t i=0; i<strings; ++i) {
        uint32_t n=read_word(source), p=header+4*(i+2);
        if ((uint64_t)pool+n>words) return 2;
        mem[p]=3; mem[p+1]=pool; mem[p+3]=n;
        for (uint32_t j=0; j<n; ++j) {
            int c=fgetc(source);
            if (c==EOF) return 2;
            mem[pool++]=(uint32_t)c;
        }
    }
    mem[7]=10000000; mem[8]=strings+2; mem[9]=pool;
    size_t scratch_page=(scratch*sizeof(uint32_t)/page)*page;
    unsigned char *scratch_data=(unsigned char *)mem+scratch_page;
    if ((scratch+1)*sizeof(uint32_t)>=scratch_page+page) return 2;
    if (mprotect(mem,size,PROT_READ) || mprotect(mem,page,PROT_READ|PROT_WRITE) ||
        mprotect(scratch_data,page,PROT_READ|PROT_WRITE)) return 2;
    unsigned char first_template[4096], scratch_template[4096];
    memcpy(first_template,mem,page);
    memcpy(scratch_template,scratch_data,page);
    for (uint32_t i=0;i<cases;++i) {
        uint32_t form=read_word(source), tag=read_word(source), prior=read_word(source);
        uint32_t expected=read_word(source), fault=read_word(source);
        memcpy(mem,first_template,page); memcpy(scratch_data,scratch_template,page);
        mem[5]=prior;
        uint32_t answer=evaluate(mem,form,tag);
        if (answer!=expected || mem[5]!=fault) {
            fprintf(stderr,"case %u returned %u / fault %u; expected %u / %u\n",i,answer,mem[5],expected,fault);
            return 3;
        }
        uint32_t values[]={answer,mem[5],mem[scratch],mem[scratch+1]};
        if (fwrite(values,sizeof(values),1,stdout)!=1) return 2;
        mem[5]=0; mem[scratch]=0; mem[scratch+1]=0;
        if (memcmp(mem,first_template,page) || memcmp(scratch_data,scratch_template,page)) {
            fprintf(stderr,"unexpected arena change in case %u\n",i);
            return 4;
        }
    }
    if (fgetc(source)!=EOF || ferror(source) || fclose(source) || fflush(stdout)) return 2;
    return munmap(mem,size)!=0;
}
