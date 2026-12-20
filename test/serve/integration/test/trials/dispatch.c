/* A fresh process runs exactly one existing client entry point. */
#include <stddef.h>
#include <string.h>

typedef int TrialEntry(int, char **);
extern TrialEntry trial_bounds, trial_controls, trial_delivery, trial_edges;
extern TrialEntry trial_internal, trial_late, trial_lifecycle, trial_mutations;
extern TrialEntry trial_pressure;
extern int trial_ordinary(void);

static int ordinary(int argc, char **argv) {
  (void)argv;
  return argc == 1 ? trial_ordinary() : 2;
}

int main(int argc, char **argv) {
  static const struct {
    const char *name;
    TrialEntry *run;
  } selections[] = {
    {"bounds", trial_bounds},
    {"controls", trial_controls},
    {"delivery", trial_delivery},
    {"edges", trial_edges},
    {"internal", trial_internal},
    {"late", trial_late},
    {"lifecycle", trial_lifecycle},
    {"mutations", trial_mutations},
    {"ordinary", ordinary},
    {"pressure", trial_pressure}
  };
  if (argc < 2) return 2;
  for (size_t i = 0; i < sizeof selections / sizeof selections[0]; ++i)
    if (!strcmp(argv[1], selections[i].name))
      return selections[i].run(argc - 1, argv + 1);
  return 2;
}
