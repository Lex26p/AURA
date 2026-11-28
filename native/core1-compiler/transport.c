/* The Linux host moves one little-endian U32 frame in each direction. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern uint32_t compile_core1(uint32_t *words)
    __asm__("aura_f_61757261436f726531436f6d70696c6572_617070_636f6d70696c65436f726531");
extern uint32_t compile_generics(uint32_t *words)
    __asm__("aura_f_61757261436f726531436f6d70696c6572_67656e6572696373_636f6d70696c6547656e6572696373");
extern uint32_t analyze_borrow(uint32_t *words)
    __asm__("aura_f_61757261436f726531436f6d70696c6572_6d656d6f7279_616e616c797a65426f72726f77");
extern uint32_t analyze_allocation(uint32_t *words)
    __asm__("aura_f_61757261436f726531436f6d70696c6572_616c6c6f636174696f6e_616e616c797a65416c6c6f636174696f6e");
extern uint8_t capture_allowed(uint32_t)
    __asm__("aura_f_617572615236506f6c696379_706f6c696379_646563696465");

extern uint8_t system_allowed(uint32_t)
    __asm__("aura_f_617572615237506f6c696379_706f6c696379_646563696465");

extern uint8_t flow_edge(const uint32_t *frame, uint32_t start, uint32_t end)
    __asm__("aura_f_617572615239506f6c696379_706f6c696379_646563696465");

int main(int argc, char **argv) {
    static uint32_t words[4096];
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        puts("AURA Core1 Compiler R9/1; producer Core1 R7/1");
        return 0;
    }
    int generic = argc == 2 && strcmp(argv[1], "--generics") == 0;
    int memory = argc == 2 && strcmp(argv[1], "--borrow") == 0;
    int allocation = argc == 2 && strcmp(argv[1], "--allocation") == 0;
    int tasks = argc == 2 && strcmp(argv[1], "--tasks") == 0;
    int system_mode = argc == 2 && strcmp(argv[1], "--system") == 0;
    int flow = argc == 2 && strcmp(argv[1], "--flow") == 0;
    if ((!flow && !system_mode && !generic && !memory && !allocation && !tasks && argc != 1) || fread(words, sizeof(words), 1, stdin) != 1 || fgetc(stdin) != EOF)
        return 64;
    /* Only input planes cross the boundary. Scratch and output planes belong
       exclusively to this invocation, even for callers using the binary ABI. */
    uint32_t accepted;
    if (flow) {
        memset(words + 3, 0, (4096 - 3) * sizeof(*words));
        words[10] = accepted = flow_edge(words, 0, 3);
    } else if (tasks || system_mode) {
        memset(words + 8, 0, 8 * sizeof(*words));
        accepted = system_mode ? system_allowed(words[0]) : capture_allowed(words[0]);
        words[10] = accepted;
    } else if (allocation) {
        memset(words + 8, 0, 8 * sizeof(*words));
        accepted = analyze_allocation(words);
    } else if (memory) {
        memset(words + 8, 0, 8 * sizeof(*words));
        accepted = analyze_borrow(words);
    } else if (generic) {
        memset(words + 8, 0, 8 * sizeof(*words));
        if (words[0] == 6 || words[0] == 7)
            memset(words + 3584, 0, (4096 - 3584) * sizeof(*words));
        accepted = compile_generics(words);
    } else {
        memset(words + 6, 0, (16 - 6) * sizeof(*words));
        memset(words + 240, 0, (304 - 240) * sizeof(*words));
        memset(words + 1552, 0, (2064 - 1552) * sizeof(*words));
        memset(words + 2576, 0, (4096 - 2576) * sizeof(*words));
        accepted = compile_core1(words);
    }
    if (fwrite(words, sizeof(words), 1, stdout) != 1)
        return 74;
    return accepted == 1 ? 0 : 1;
}
