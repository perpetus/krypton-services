/* Compiled, never run. The numbers have to match src/abi.rs. */
#include "krypton_sync.h"

#define SIZE(type, size) _Static_assert(sizeof(type) == (size), #type)
#define PLACE(type, field, place) \
  _Static_assert(offsetof(type, field) == (place), #type "." #field)

SIZE(void*, 8);
SIZE(KsBytes, 16);
SIZE(KsField, 24);
SIZE(KsItem, 24);
SIZE(KsList, 32);
SIZE(KsBrowser, 32);
SIZE(KsApply, 40);
SIZE(KsRecord, 40);
SIZE(KsDevice, 40);
SIZE(KsReport, 64);
SIZE(KsHost, 40);
SIZE(KsSetup, 80);
SIZE(KsFailure, 24);
SIZE(KsApi, 104);
PLACE(KsList, next_id, 8);
PLACE(KsReport, code, 8);
PLACE(KsReport, needs_key, 25);
PLACE(KsReport, recovery_key, 32);
PLACE(KsReport, devices, 48);
PLACE(KsHost, should_stop, 32);
PLACE(KsApi, look, 16);
PLACE(KsApi, remove_device, 96);
