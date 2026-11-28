/* Measure what CPython 3.13's PyRefTracer costs a process.
 *
 * PyRefTracer_SetTracer installs a callback that runs on every object
 * creation and every deallocation. Modes:
 *   noop  - callback returns at once: the hook's own cost
 *   count - count creations and destructions
 *   ring  - also record (event, object, type) into a 1M-entry ring buffer
 *           in this process's memory, which a reader such as heapspy could
 *           consume from outside: what an integration would cost.
 */
#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <stdint.h>

#define RING (1u << 20)
typedef struct { uintptr_t obj, type; uint32_t event, pad; } entry_t;
static entry_t ring[RING];
static volatile uint64_t head = 0;
static uint64_t created = 0, destroyed = 0;

static int t_noop(PyObject *o, PyRefTracerEvent e, void *d) { return 0; }
static int t_count(PyObject *o, PyRefTracerEvent e, void *d) {
    if (e == PyRefTracer_CREATE) created++; else destroyed++;
    return 0;
}
static int t_ring(PyObject *o, PyRefTracerEvent e, void *d) {
    if (e == PyRefTracer_CREATE) created++; else destroyed++;
    entry_t *x = &ring[head & (RING - 1)];
    x->obj = (uintptr_t)o;
    x->type = (uintptr_t)Py_TYPE(o);
    x->event = (uint32_t)e;
    head++;
    return 0;
}

static PyObject *start(PyObject *self, PyObject *args) {
    const char *mode;
    if (!PyArg_ParseTuple(args, "s", &mode)) return NULL;
    PyRefTracer f = !strcmp(mode, "noop") ? t_noop : !strcmp(mode, "count") ? t_count : t_ring;
    if (PyRefTracer_SetTracer(f, NULL) < 0) return NULL;
    Py_RETURN_NONE;
}
static PyObject *stop(PyObject *self, PyObject *noargs) {
    if (PyRefTracer_SetTracer(NULL, NULL) < 0) return NULL;
    Py_RETURN_NONE;
}
static PyObject *counts(PyObject *self, PyObject *noargs) {
    return Py_BuildValue("KKK", (unsigned long long)created, (unsigned long long)destroyed,
                         (unsigned long long)head);
}
static PyObject *ring_addr(PyObject *self, PyObject *noargs) {
    return Py_BuildValue("KKK", (unsigned long long)(uintptr_t)ring,
                         (unsigned long long)(uintptr_t)&head, (unsigned long long)RING);
}
static PyMethodDef methods[] = {
    {"start", start, METH_VARARGS, "start(mode)"},
    {"stop", stop, METH_NOARGS, "stop()"},
    {"counts", counts, METH_NOARGS, "(created, destroyed, ring head)"},
    {"ring_addr", ring_addr, METH_NOARGS, "(ring address, head address, entries)"},
    {NULL, NULL, 0, NULL},
};
static struct PyModuleDef mod = {PyModuleDef_HEAD_INIT, "reftrace", NULL, -1, methods};
PyMODINIT_FUNC PyInit_reftrace(void) { return PyModule_Create(&mod); }
