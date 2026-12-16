/*
 * libFuzzer entry for python-zstandard's C backend.
 *
 * The C extension (c-ext/backend_c.c, which #includes every c-ext/*.c and the vendored zstd/zstd.c)
 * is compiled into this binary with the sanitizer + coverage flags and registered as the builtin
 * module `zstandard.backend_c`. An embedded CPython (the distro libpython, uninstrumented, like any
 * apt library) imports the upstream `zstandard` package, which picks that builtin backend, and a
 * Python driver function (mayhem/harnesses/fuzz_zstd.py, chosen by PYFUZZ_FUNC at compile time)
 * exercises the public API with each input.
 *
 * An exception the driver does not explicitly expect (anything other than the documented
 * ZstdError / ValueError / ... rejections) or a failed round-trip assertion is a finding: it is
 * printed and the process aborts.
 *
 * State kept across inputs: the interpreter and the imported modules. The drivers create every
 * zstandard object per input, and the module keeps no mutable global settings, so each input's
 * result depends only on that input.
 */
#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#ifndef PYFUZZ_ROOT
#error "PYFUZZ_ROOT (the source tree holding zstandard/ and mayhem/harnesses/) must be defined"
#endif
#ifndef PYFUZZ_FUNC
#error "PYFUZZ_FUNC (the driver function in fuzz_zstd.py) must be defined"
#endif

PyMODINIT_FUNC PyInit_backend_c(void);

static PyObject *driver_fn;

static void die(const char *what) {
    fprintf(stderr, "pyfuzz: %s\n", what);
    if (PyErr_Occurred())
        PyErr_Print();
    abort();
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    PyStatus st;

    /* Use the system malloc for every Python allocation so ASan sees object/buffer bounds
       (pymalloc arenas would hide overflows into neighbouring small objects). */
    PyPreConfig pre;
    PyPreConfig_InitIsolatedConfig(&pre);
    pre.allocator = PYMEM_ALLOCATOR_MALLOC;
    st = Py_PreInitialize(&pre);
    if (PyStatus_Exception(st))
        Py_ExitStatusException(st);

    if (PyImport_AppendInittab("zstandard.backend_c", PyInit_backend_c) != 0)
        die("PyImport_AppendInittab failed");

    PyConfig cfg;
    PyConfig_InitIsolatedConfig(&cfg);
    cfg.install_signal_handlers = 0; /* libFuzzer / sanitizers own the signals */
    cfg.write_bytecode = 0;          /* the image is read-only under Mayhem */
    cfg.site_import = 0;
    st = PyConfig_SetString(&cfg, &cfg.home, L"/usr");
    if (PyStatus_Exception(st))
        Py_ExitStatusException(st);
    st = Py_InitializeFromConfig(&cfg);
    PyConfig_Clear(&cfg);
    if (PyStatus_Exception(st))
        Py_ExitStatusException(st);

    if (PyRun_SimpleString("import os, sys\n"
                           "os.environ['PYTHON_ZSTANDARD_IMPORT_POLICY'] = 'cext'\n"
                           "sys.path[0:0] = ['" PYFUZZ_ROOT "', '" PYFUZZ_ROOT "/mayhem/harnesses']\n"
                           "import zstandard\n"
                           "assert zstandard.backend == 'cext', zstandard.backend\n"
                           "assert zstandard.backend_c.__spec__.origin == 'built-in', "
                           "zstandard.backend_c.__spec__\n") != 0)
        die("failed to import zstandard with the instrumented builtin backend");

    PyObject *mod = PyImport_ImportModule("fuzz_zstd");
    if (!mod)
        die("cannot import fuzz_zstd");
    driver_fn = PyObject_GetAttrString(mod, PYFUZZ_FUNC);
    Py_DECREF(mod);
    if (!driver_fn || !PyCallable_Check(driver_fn))
        die("driver function " PYFUZZ_FUNC " missing");
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    PyObject *arg = PyBytes_FromStringAndSize((const char *)data, (Py_ssize_t)size);
    if (!arg)
        die("PyBytes_FromStringAndSize failed");
    PyObject *ret = PyObject_CallOneArg(driver_fn, arg);
    Py_DECREF(arg);
    if (!ret)
        die("uncaught Python exception in " PYFUZZ_FUNC);
    int rc = (ret == Py_False) ? -1 : 0; /* driver returns False to reject an input */
    Py_DECREF(ret);
    return rc;
}
