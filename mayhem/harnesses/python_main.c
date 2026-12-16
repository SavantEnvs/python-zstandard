/* Test-suite interpreter: the distro CPython's main(), linked as a project binary so the
   functional suite (mayhem/test.sh) runs through a program built from this tree. */
#include <Python.h>
int main(int argc, char **argv) { return Py_BytesMain(argc, argv); }
