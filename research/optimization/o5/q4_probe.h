#include <pthread.h>
#include <stdint.h>
void mark(const char *, uint64_t, uint64_t);
void boundary(const char *, uint64_t, uint64_t);
typedef enum { CHANNEL, GUARD, TICKET, REGION, EPOCH, GATE, DOMAINS } Domain;
int o5_mlock(Domain, pthread_mutex_t *);
int o5_munlock(Domain, pthread_mutex_t *);
int rdlock(Domain, pthread_rwlock_t *);
int wrlock(Domain, pthread_rwlock_t *);
int trywrlock(Domain, pthread_rwlock_t *);
int rwunlock(Domain, pthread_rwlock_t *);
int cond(Domain, pthread_cond_t *, pthread_mutex_t *);
