#import "Hotd0gShim.h"
#import "krw.h"
#import "demo_target.h"

extern int proc_listpids(uint32_t type, uint32_t typeInfo, void *buffer, int bufferSize);
extern int proc_name(int pid, void *buffer, uint32_t bufferSize);
