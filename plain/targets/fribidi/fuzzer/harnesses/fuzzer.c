#include "../../target/lib/fribidi.h"
#include <stdint.h>
#include <stdlib.h>

static int initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
      if (Size > 1048576) {
          return 0;
      }

      if (!initialized) {
          initialized = 1;
      }

      if (Size == 0) {
          return 0;
      }

      FriBidiChar *logical = (FriBidiChar*)malloc(Size *
  sizeof(FriBidiChar));
      if (!logical) {
          return 0;
      }

      for (size_t i = 0; i < Size; i++) {
          logical[i] = (FriBidiChar)Data[i];
      }

      FriBidiChar *visual = (FriBidiChar*)malloc(Size *
  sizeof(FriBidiChar));
      FriBidiStrIndex *ltov = (FriBidiStrIndex*)malloc(Size *
   sizeof(FriBidiStrIndex));
      FriBidiStrIndex *vtol = (FriBidiStrIndex*)malloc(Size *
   sizeof(FriBidiStrIndex));
      FriBidiLevel *levels = (FriBidiLevel*)malloc(Size *
  sizeof(FriBidiLevel));

      if (visual && ltov && vtol && levels) {
          FriBidiParType base_dir = FRIBIDI_PAR_ON;
          fribidi_log2vis(logical, Size, &base_dir, visual,
  ltov, vtol, levels);
      }

      free(logical);
      if (visual) free(visual);
      if (ltov) free(ltov);
      if (vtol) free(vtol);
      if (levels) free(levels);

      return 0;
  }