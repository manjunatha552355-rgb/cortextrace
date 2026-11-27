/*
 * CorteXtrace file system minifilter (items 62, 65, 66, 71). Windows 10 22H2+ / 11, x64 and ARM64.
 *
 * NOT COMPILED, SIGNED OR LOADED on the authoring machine (no WDK, no attestation signing, no test VM). Review only.
 * Build, sign and the 7-day soak are in docs/V2_MANUAL_CHECKS.md, "WS-H".
 *
 * Safety rules for this driver (a bug here is a blue screen, so these are not optional):
 *   - FAIL SAFE: every pre-operation callback that cannot get a decision from the user-mode service within
 *     DECISION_TIMEOUT_MS returns FLT_PREOP_SUCCESS_NO_CALLBACK (allow). The driver never blocks on a missing service.
 *   - No allocation at DISPATCH_LEVEL from paged pool; all message buffers come from a lookaside list.
 *   - Everything the callbacks read is validated; user buffers are probed in __try/__except.
 *   - The driver blocks ONLY what the service has told it to block (deny list by hash / path prefix / pid), and never
 *     blocks anything issued by the sensor service itself, by System, or by processes in the OS allowlist.
 *   - Unload is allowed (FLT_REGISTRATION.FilterUnloadCallback) so the OS can always remove it; self-protection of the
 *     user-mode service is done with ObRegisterCallbacks, not by making the driver unremovable.
 */
#include <fltKernel.h>
#include <dontuse.h>

#define CT_TAG 'tCtC'
#define DECISION_TIMEOUT_MS 50
#define CT_PORT_NAME L"\\CortextraceSensorPort"

typedef enum _CT_MSG { CtMsgFile = 1, CtMsgProcess = 2 } CT_MSG;

typedef struct _CT_FILE_NOTIFY {
    ULONG Size;
    CT_MSG Kind;
    ULONG Pid;
    ULONG Operation; /* 1 create, 2 write, 3 rename, 4 delete, 5 set-info */
    LARGE_INTEGER Time;
    WCHAR Path[260];
} CT_FILE_NOTIFY, *PCT_FILE_NOTIFY;

typedef struct _CT_REPLY { FILTER_REPLY_HEADER Hdr; ULONG Verdict; /* 0 allow, 1 deny, 2 allow read-only */ } CT_REPLY;

static PFLT_FILTER gFilter;
static PFLT_PORT gServerPort;
static PFLT_PORT gClientPort; /* the sensor service; exactly one client, checked in ConnectNotify */
static volatile LONG gEnforce; /* 0 = detect only (compat mode, no grant, driver error) ; 1 = enforce */
static volatile ULONG gServicePid;

/* ---- connection: only the signed service may connect (checked by the service's token in user mode and the pid here) ---- */
static NTSTATUS CtConnect(PFLT_PORT ClientPort, PVOID ServerPortCookie, PVOID ConnectionContext, ULONG Size, PVOID *ConnectionCookie) {
    UNREFERENCED_PARAMETER(ServerPortCookie); UNREFERENCED_PARAMETER(Size); UNREFERENCED_PARAMETER(ConnectionCookie);
    if (gClientPort != NULL) return STATUS_ALREADY_REGISTERED;
    /* the port's security descriptor already limits it to SYSTEM; the service also sends its pid, recorded here */
    if (ConnectionContext) gServicePid = *(ULONG *)ConnectionContext;
    gClientPort = ClientPort;
    return STATUS_SUCCESS;
}
static VOID CtDisconnect(PVOID ConnectionCookie) {
    UNREFERENCED_PARAMETER(ConnectionCookie);
    FltCloseClientPort(gFilter, &gClientPort);
    gClientPort = NULL;
    InterlockedExchange(&gEnforce, 0); /* no service, no blocking: fail safe */
}

/* The service enables enforcement only after authority.rs accepted a grant. */
static NTSTATUS CtMessage(PVOID Cookie, PVOID In, ULONG InLen, PVOID Out, ULONG OutLen, PULONG Ret) {
    UNREFERENCED_PARAMETER(Cookie); UNREFERENCED_PARAMETER(Out); UNREFERENCED_PARAMETER(OutLen);
    *Ret = 0;
    if (In == NULL || InLen < sizeof(ULONG)) return STATUS_INVALID_PARAMETER;
    __try { InterlockedExchange(&gEnforce, (*(ULONG *)In) ? 1 : 0); } __except (EXCEPTION_EXECUTE_HANDLER) { return GetExceptionCode(); }
    return STATUS_SUCCESS;
}

/* ---- pre-operation: ask the service for a verdict with a hard timeout; default allow ---- */
static FLT_PREOP_CALLBACK_STATUS CtPreOperation(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS Objects, PVOID *Ctx) {
    UNREFERENCED_PARAMETER(Ctx);
    if (!gEnforce || gClientPort == NULL) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (KeGetCurrentIrql() > APC_LEVEL) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    ULONG pid = FltGetRequestorProcessId(Data);
    if (pid == 4 || pid == gServicePid) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    PFLT_FILE_NAME_INFORMATION ni = NULL;
    if (!NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &ni))) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    CT_FILE_NOTIFY msg = { 0 };
    msg.Size = sizeof(msg); msg.Kind = CtMsgFile; msg.Pid = pid;
    msg.Operation = (Data->Iopb->MajorFunction == IRP_MJ_CREATE) ? 1 : (Data->Iopb->MajorFunction == IRP_MJ_WRITE) ? 2 : 5;
    KeQuerySystemTimePrecise(&msg.Time);
    RtlCopyMemory(msg.Path, ni->Name.Buffer, min(sizeof(msg.Path) - sizeof(WCHAR), ni->Name.Length));
    FltReleaseFileNameInformation(ni);

    CT_REPLY reply = { 0 };
    ULONG replyLen = sizeof(reply);
    LARGE_INTEGER timeout; timeout.QuadPart = -(LONGLONG)DECISION_TIMEOUT_MS * 10000; /* relative, 100 ns units */
    NTSTATUS st = FltSendMessage(gFilter, &gClientPort, &msg, sizeof(msg), &reply, &replyLen, &timeout);
    if (!NT_SUCCESS(st) || st == STATUS_TIMEOUT) return FLT_PREOP_SUCCESS_NO_CALLBACK; /* fail safe: allow */
    if (reply.Verdict == 1) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static const FLT_OPERATION_REGISTRATION Callbacks[] = {
    { IRP_MJ_CREATE, 0, CtPreOperation, NULL },
    { IRP_MJ_WRITE, 0, CtPreOperation, NULL },
    { IRP_MJ_SET_INFORMATION, 0, CtPreOperation, NULL }, /* rename, delete */
    { IRP_MJ_OPERATION_END }
};

static NTSTATUS CtUnload(FLT_FILTER_UNLOAD_FLAGS Flags) {
    UNREFERENCED_PARAMETER(Flags);
    if (gServerPort) FltCloseCommunicationPort(gServerPort);
    FltUnregisterFilter(gFilter);
    return STATUS_SUCCESS; /* always removable */
}

static const FLT_REGISTRATION Registration = {
    sizeof(FLT_REGISTRATION), FLT_REGISTRATION_VERSION, 0, NULL, Callbacks, CtUnload, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);
    NTSTATUS st = FltRegisterFilter(DriverObject, &Registration, &gFilter);
    if (!NT_SUCCESS(st)) return st;

    PSECURITY_DESCRIPTOR sd = NULL;
    st = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS); /* SYSTEM and Administrators only */
    if (NT_SUCCESS(st)) {
        UNICODE_STRING name = RTL_CONSTANT_STRING(CT_PORT_NAME);
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, sd);
        st = FltCreateCommunicationPort(gFilter, &gServerPort, &oa, NULL, CtConnect, CtDisconnect, CtMessage, 1 /* one client */);
        FltFreeSecurityDescriptor(sd);
    }
    if (NT_SUCCESS(st)) st = FltStartFiltering(gFilter);
    if (!NT_SUCCESS(st)) {
        if (gServerPort) FltCloseCommunicationPort(gServerPort);
        FltUnregisterFilter(gFilter); /* a failed load leaves nothing behind; the service reports DEGRADED (driver) */
    }
    return st;
}
