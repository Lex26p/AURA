/* Transport for the Core0 physical region planner. One LE32 input and output.
 * Graph traversal, scope validation and edit selection run in the AURA object. */
#include <stdint.h>
#include <stdio.h>

extern uint32_t outline(uint32_t *words)
    __asm__("aura_f_61757261506879736963616c506c616e6e6572_617070_6f75746c696e65");

int main(void) {
    static uint32_t words[4096];
    if (fread(words, sizeof(words), 1, stdin) != 1 || fgetc(stdin) != EOF)
        return 64;
    if (outline(words) != 1)
        return 1;
    return fwrite(words, sizeof(words), 1, stdout) == 1 ? 0 : 74;
}
