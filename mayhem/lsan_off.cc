// Leak detection is not the bug class this fleet fuzzes for (SPEC §6.2 item 15); the embedded
// interpreter also keeps module-level objects alive for the life of the process.
extern "C" int __lsan_is_turned_off() { return 1; }
