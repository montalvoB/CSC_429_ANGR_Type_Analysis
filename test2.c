#include <stdio.h>

#include <stdint.h>

#include <stdbool.h>



int main(void) {

    bool flag = true;

    int32_t a = 41;

    uint32_t b = 101;

    char c = 'A';

    int8_t d = -5;



    uint32_t result = b + (uint32_t)c + (uint32_t)d;

    if (flag) {

        result += (uint32_t)a;

    }



    printf("Sum: %u\n", result);

    return 0;

}

