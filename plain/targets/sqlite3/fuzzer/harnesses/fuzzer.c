#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

// Forward declarations from target
typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;

#define SQLITE_OK           0
#define SQLITE_ROW          100

extern int sqlite3_open(const char *filename, sqlite3 **ppDb);
extern int sqlite3_close(sqlite3 *db);
extern int sqlite3_prepare_v2(sqlite3 *db, const char *zSql, int nByte, sqlite3_stmt **ppStmt, const char **pzTail);
extern int sqlite3_step(sqlite3_stmt *pStmt);
extern int sqlite3_finalize(sqlite3_stmt *pStmt);
extern int sqlite3_initialize(void);

static int initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 1048576) {
    return 0;
  }

  if (!initialized) {
    sqlite3_initialize();
    initialized = 1;
  }

  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  
  int rc = sqlite3_open(":memory:", &db);
  if (rc != SQLITE_OK) {
    return 0;
  }

  char *sql = (char*)malloc(size + 1);
  if (!sql) {
    sqlite3_close(db);
    return 0;
  }
  
  memcpy(sql, data, size);
  sql[size] = '\0';

  rc = sqlite3_prepare_v2(db, sql, size, &stmt, NULL);
  if (rc == SQLITE_OK && stmt) {
    while (sqlite3_step(stmt) == SQLITE_ROW) {
    }
    sqlite3_finalize(stmt);
  }

  free(sql);
  sqlite3_close(db);
  return 0;
}