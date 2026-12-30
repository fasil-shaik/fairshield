// DO NOT DEPLOY — Intentionally vulnerable C test fixture
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void handle(char *input) {
  char buf[32];
  strcpy(buf, input);
  printf(input);
  system(input);
}
