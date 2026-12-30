/* A write through a pointer to a row of a two-dimensional char array that is
 * a struct member at a nonzero offset, with a symbolic row index, is lost. */
#include <assert.h>
#include <stdlib.h>

typedef struct {
  int pad;          /* puts the array at a nonzero offset */
  char rows[3][4];
} S;

int nondet_int(void);

static int pick(void)
{
#ifdef __CPROVER__
  int i = nondet_int();
  __CPROVER_assume(i >= 0 && i < 3);
  return i;
#else
  return 1 + rand() % 2; /* native: 1 or 2 */
#endif
}

/* Defect: the write through p is lost for a symbolic i. */
void row_pointer_write(void)
{
  S s = {0};
  int i = pick();
  char *p = s.rows[i];
  p[0] = 'x';
  assert(s.rows[i][0] == 'x'); /* holds in C; CBMC reports FAILURE */
}

/* The same defect makes a false assertion VERIFY. */
void false_success(void)
{
  S s = {0};
  int i = pick();
#ifdef __CPROVER__
  __CPROVER_assume(i == 1 || i == 2);
#endif
  char *p = s.rows[i];
  p[0] = 'x';
  assert(s.rows[i][0] == 0); /* false in C; CBMC reports SUCCESS */
}

/* Controls, all correct in CBMC. */
void control_direct_index(void)
{
  S s = {0};
  int i = pick();
  s.rows[i][0] = 'x';
  assert(s.rows[i][0] == 'x');
}

void control_constant_row(void)
{
  S s = {0};
  char *p = s.rows[2];
  p[0] = 'x';
  assert(s.rows[2][0] == 'x');
}

typedef struct { char rows[3][4]; } Z; /* the array at offset 0 */
void control_zero_offset(void)
{
  Z s = {0};
  int i = pick();
  char *p = s.rows[i];
  p[0] = 'x';
  assert(s.rows[i][0] == 'x');
}

int main(void)
{
#ifdef RUN_FALSE
  false_success(); /* aborts: the assertion is false in C */
  return 0;
#endif
  for (int k = 0; k < 100; k++) {
    row_pointer_write();
    control_direct_index();
    control_constant_row();
    control_zero_offset();
  }
  /* false_success's assertion is false in C: it aborts natively. */
  return 0;
}
