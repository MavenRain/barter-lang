#ifndef BARTER_SERVICE_TEST_CHECKS_H
#define BARTER_SERVICE_TEST_CHECKS_H
/* Client interfaces only. No production includes or payment serializers. */
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

typedef enum { DIRECT, MODERN, LEGACY } Hop;
typedef enum { AMEND, BAD_HIGH, BAD_LOW } Sequence;
typedef enum {
  JOURNAL_BRANCH = 1, JOURNAL_APPEND, JOURNAL_BANNER, JOURNAL_PRICE,
  JOURNAL_EXCHANGE, JOURNAL_REQUEST, JOURNAL_RESPONSE, JOURNAL_LIFECYCLE,
  JOURNAL_GATE, JOURNAL_COUNTS, JOURNAL_WORKER, JOURNAL_REAP,
  JOURNAL_STUB, JOURNAL_WRITER, JOURNAL_SETTLEMENT, JOURNAL_CASE,
  JOURNAL_FAILURE, JOURNAL_FAILURE_CHILD, JOURNAL_CHILD_STREAM, JOURNAL_REPEAT
} Observation;

typedef struct {
  pid_t pid;
  int out, err;
  uint16_t port;
} Child;
typedef struct {
  const char *answer, *height, *amount;
} ExpectedPrice;

#define REQUIRE(x) do { if (!(x)) stop_case(__FILE__,__LINE__); } while (0)
void stop_case(const char *, int);
void client_begin(void);
void client_finish(void);
uint64_t test_ms(void);
void ready_io(int, short);
void local_pair(int [2]);
void record_bytes(Observation, const void *, size_t);
void record_line(Observation, const char *);
int connect_local(uint16_t);
int narrow_socket(uint16_t);
void exact_write(int, const void *, size_t);
void read_exact(int, void *, size_t);
void require_eof(int);
uint16_t assign_local(void);
void start_child(Child *, char *const [], int);
void start_ordinary(Child *, char *const [], const char *);
void check_decoy(const char *);
void stop_child(Child *);
void reap_child(Child *, int);
void begin_stack(uint16_t);
void unpaid_all(unsigned, const ExpectedPrice *);
void end_stack(void);
void replay_cases(Sequence);
#endif
