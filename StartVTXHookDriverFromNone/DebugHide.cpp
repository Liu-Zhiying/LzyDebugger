#define DH_USE_EPT 1
#include "DebugHide.h"
#include "HookFunction.h"
#include "ntapi.h"
#include "main.h"
#include "ProcessThreadHelper.h"
#include <aux_klib.h>

ULONG g_DH_DebugMask = 0;
PUCHAR g_DH_Win32kBase = NULL;
ULONG g_DH_Win32kSize = 0;

typedef NTSTATUS(NTAPI* PDbgkpSetProcessDebugObject)(PEPROCESS Process, PDEBUG_OBJECT DebugObject, NTSTATUS MsgStatus, PETHREAD LastThread);
typedef NTSTATUS(NTAPI* PDbgkCopyProcessDebugPort)(PEPROCESS Process, PEPROCESS ParentProcess, PVOID DebugObject, PBOOLEAN pInherited);
typedef NTSTATUS(NTAPI* PDbgkClearProcessDebugObject)(PEPROCESS Process, PDEBUG_OBJECT DebugObject);
typedef VOID(NTAPI* PDbgkCreateThread)(PETHREAD Thread);
typedef VOID(NTAPI* PDbgkExitThread)(ULONG ExitStatus);
typedef VOID(NTAPI* PDbgkExitProcess)(NTSTATUS ExitStatus);
typedef VOID(NTAPI* PDbgkMapViewOfSection)(PEPROCESS Process, PVOID SectionObject, PVOID BaseAddress);
typedef VOID(NTAPI* PDbgkUnMapViewOfSection)(PEPROCESS Process, PVOID BaseAddress);
typedef BOOLEAN(NTAPI* PDbgkForwardException)(PEXCEPTION_RECORD ExceptionRecord, BOOLEAN DebugException, BOOLEAN SecondChance);
typedef NTSTATUS(NTAPI* PNtDebugActiveProcess)(HANDLE ProcessHandle, HANDLE DebugObjectHandle);
typedef NTSTATUS(NTAPI* PNtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* PNtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* PNtSetInformationThread)(HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS(NTAPI* PNtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* PNtTerminateProcess)(HANDLE, NTSTATUS);
typedef NTSTATUS(NTAPI* PNtClose)(HANDLE);
typedef HANDLE(NTAPI* PNtUserFindWindowEx)(HANDLE, HANDLE, PUNICODE_STRING, PUNICODE_STRING, ULONG);
typedef INT(NTAPI* PNtUserGetClassName)(HANDLE, int, PUNICODE_STRING);
typedef INT(NTAPI* PNtUserInternalGetWindowText)(HANDLE, PWSTR, INT);
typedef HANDLE(NTAPI* PNtUserQueryWindow)(HANDLE, ULONG);
typedef NTSTATUS(NTAPI* PNtUserBuildHwndList)(HANDLE, HANDLE, BOOLEAN, BOOLEAN, ULONG, ULONG, HANDLE*, PULONG);
typedef HANDLE(NTAPI* PNtUserGetForegroundWindow)(void);


static PDbgkpSetProcessDebugObject pOld_SetProcessDebugObject = NULL;
static PDbgkpSetProcessDebugObject pCaller_SetProcessDebugObject = NULL;
static PDbgkCopyProcessDebugPort pOld_CopyProcessDebugPort = NULL;
static PDbgkCopyProcessDebugPort pCaller_CopyProcessDebugPort = NULL;
static PDbgkClearProcessDebugObject pOld_ClearProcessDebugObject = NULL;
static PDbgkClearProcessDebugObject pCaller_ClearProcessDebugObject = NULL;
static PDbgkCreateThread pOld_CreateThread = NULL;
static PDbgkCreateThread pCaller_CreateThread = NULL;
static PDbgkExitThread pOld_ExitThread = NULL;
static PDbgkExitThread pCaller_ExitThread = NULL;
static PDbgkExitProcess pOld_ExitProcess = NULL;
static PDbgkExitProcess pCaller_ExitProcess = NULL;
static PDbgkMapViewOfSection pOld_MapViewOfSection = NULL;
static PDbgkMapViewOfSection pCaller_MapViewOfSection = NULL;
static PDbgkUnMapViewOfSection pOld_UnMapViewOfSection = NULL;
static PDbgkUnMapViewOfSection pCaller_UnMapViewOfSection = NULL;
static PDbgkForwardException pOld_ForwardException = NULL;
static PDbgkForwardException pCaller_ForwardException = NULL;
static PNtDebugActiveProcess pOld_NtDebugActiveProcess = NULL;
static PNtDebugActiveProcess pCaller_NtDebugActiveProcess = NULL;
static PNtQueryInformationProcess pOld_NtQueryInformationProcess = NULL;
static PNtQueryInformationProcess pCaller_NtQueryInformationProcess = NULL;
static PNtQueryInformationThread pOld_NtQueryInformationThread = NULL;
static PNtQueryInformationThread pCaller_NtQueryInformationThread = NULL;
static PNtSetInformationThread pOld_NtSetInformationThread = NULL;
static PNtSetInformationThread pCaller_NtSetInformationThread = NULL;
static PNtQueryObject pOld_NtQueryObject = NULL;
static PNtQueryObject pCaller_NtQueryObject = NULL;
static PNtTerminateProcess pOld_NtTerminateProcess = NULL;
static PNtTerminateProcess pCaller_NtTerminateProcess = NULL;
static PNtClose pOld_NtClose = NULL;
static PNtClose pCaller_NtClose = NULL;
static PNtUserFindWindowEx pOld_FindWindowEx = NULL;
static PNtUserFindWindowEx pCaller_FindWindowEx = NULL;
static PNtUserGetClassName pOld_GetClassName = NULL;
static PNtUserGetClassName pCaller_GetClassName = NULL;
static PNtUserInternalGetWindowText pOld_InternalGetWindowText = NULL;
static PNtUserInternalGetWindowText pCaller_InternalGetWindowText = NULL;
static PNtUserBuildHwndList pOld_BuildHwndList = NULL;
static PNtUserBuildHwndList pCaller_BuildHwndList = NULL;
static PNtUserGetForegroundWindow pOld_GetForegroundWindow = NULL;
static PNtUserGetForegroundWindow pCaller_GetForegroundWindow = NULL;
static PNtUserQueryWindow pNtUserQueryWindow = NULL;



namespace DebugHide
{
#pragma code_seg("PAGE")

	typedef struct _DH_BINDING
	{
		HANDLE Pid;
		PDEBUG_OBJECT Object;
		BOOLEAN InitialBreakIssued;
	} DH_BINDING;

	typedef struct _DH_HIDDEN_THREAD
	{
		HANDLE Pid;
		HANDLE Tid;
	} DH_HIDDEN_THREAD;

	constexpr UINT32 DH_VECTOR_TAG = MAKE_TAG('d', 'h', 'v', ' ');
	typedef KernelVector<DH_BINDING, DH_VECTOR_TAG> DH_BINDING_VECTOR;
	typedef KernelVector<DH_HIDDEN_THREAD, DH_VECTOR_TAG> DH_HIDDEN_THREAD_VECTOR;

	static DECLSPEC_ALIGN(16) UINT8 g_BindingVectorStorage[sizeof(DH_BINDING_VECTOR)];
	static DECLSPEC_ALIGN(16) UINT8 g_HiddenThreadVectorStorage[sizeof(DH_HIDDEN_THREAD_VECTOR)];
	static DH_BINDING_VECTOR* g_Bindings = NULL;
	static DH_HIDDEN_THREAD_VECTOR* g_HiddenThreads = NULL;
	static KSPIN_LOCK g_Lock;
	static KSPIN_LOCK g_HiddenThreadLock;
	static BOOLEAN g_DebugHideVectorsInited = FALSE;
	static BOOLEAN g_DhAuxKlibInited = FALSE;
	static BOOLEAN g_DebugHideMainInstalled = FALSE;
	static BOOLEAN g_DebugHideWin32kInstalled = FALSE;
	static PNtProtectVirtualMemory pOld_NtProtectVirtualMemory = NULL;
	static PNtProtectVirtualMemory pCaller_NtProtectVirtualMemory = NULL;

	static BOOLEAN AreDebugHideVectorsReady()
	{
		return g_DebugHideVectorsInited && g_Bindings != NULL && g_HiddenThreads != NULL;
	}

#pragma code_seg("PAGE")

	static VOID RecordHiddenThread(HANDLE Pid, HANDLE Tid)
	{
		if (Pid == NULL || Tid == NULL || !AreDebugHideVectorsReady()) return;
		KIRQL OldIrql;
		BOOLEAN Found = FALSE;
		KeAcquireSpinLock(&g_HiddenThreadLock, &OldIrql);
		for (SIZE_TYPE i = 0; i < g_HiddenThreads->Length(); ++i)
		{
			const DH_HIDDEN_THREAD& item = (*g_HiddenThreads)[i];
			if (item.Pid == Pid && item.Tid == Tid)
			{
				Found = TRUE;
				break;
			}
		}
		if (!Found)
		{
			DH_HIDDEN_THREAD item = { Pid, Tid };
			g_HiddenThreads->PushBack(item);
		}
		KeReleaseSpinLock(&g_HiddenThreadLock, OldIrql);
	}

#pragma code_seg()

	static BOOLEAN IsHiddenThread(HANDLE Pid, HANDLE Tid)
	{
		if (Pid == NULL || Tid == NULL || !AreDebugHideVectorsReady()) return FALSE;
		KIRQL OldIrql;
		BOOLEAN Found = FALSE;
		KeAcquireSpinLock(&g_HiddenThreadLock, &OldIrql);
		for (SIZE_TYPE i = 0; i < g_HiddenThreads->Length(); ++i)
		{
			const DH_HIDDEN_THREAD& item = (*g_HiddenThreads)[i];
			if (item.Pid == Pid && item.Tid == Tid)
			{
				Found = TRUE;
				break;
			}
		}
		KeReleaseSpinLock(&g_HiddenThreadLock, OldIrql);
		return Found;
	}

#pragma code_seg()
	static BOOLEAN Lookup(HANDLE Pid, PDEBUG_OBJECT* pObject)
	{
		if (Pid == NULL || !AreDebugHideVectorsReady()) return FALSE;
		BOOLEAN Found = FALSE;
		KIRQL OldIrql;
		KeAcquireSpinLock(&g_Lock, &OldIrql);
		for (SIZE_TYPE i = 0; i < g_Bindings->Length(); ++i)
		{
			const DH_BINDING& item = (*g_Bindings)[i];
			if (item.Pid == Pid && item.Object != NULL)
			{
				if (pObject) *pObject = item.Object;
				Found = TRUE;
				break;
			}
		}
		KeReleaseSpinLock(&g_Lock, OldIrql);
		return Found;
	}

#pragma code_seg()

	static VOID Bind(HANDLE Pid, PDEBUG_OBJECT Object)
	{
		if (Pid == NULL || Object == NULL || !AreDebugHideVectorsReady()) return;
		KIRQL OldIrql;
		KeAcquireSpinLock(&g_Lock, &OldIrql);
		for (SIZE_TYPE i = 0; i < g_Bindings->Length(); ++i)
		{
			DH_BINDING& item = (*g_Bindings)[i];
			if (item.Pid == Pid)
			{
				item.Object = Object;
				KeReleaseSpinLock(&g_Lock, OldIrql);
				return;
			}
		}
		DH_BINDING item = { Pid, Object, FALSE };
		g_Bindings->PushBack(item);
		KeReleaseSpinLock(&g_Lock, OldIrql);
	}

#pragma code_seg()

	static VOID Unbind(HANDLE Pid)
	{
		if (Pid == NULL || !AreDebugHideVectorsReady()) return;
		KIRQL OldIrql;
		KeAcquireSpinLock(&g_Lock, &OldIrql);
		for (SIZE_TYPE i = g_Bindings->Length(); i > 0; --i)
		{
			if ((*g_Bindings)[i - 1].Pid == Pid)
				g_Bindings->Remove(i - 1);
		}
		KeReleaseSpinLock(&g_Lock, OldIrql);
	}

#pragma code_seg()
	static BOOLEAN IsCurrentBound(PDEBUG_OBJECT* pObject)
	{
		return Lookup(PsGetCurrentProcessId(), pObject);
	}

#pragma code_seg()
	static BOOLEAN IsCurrentProcessHandle(HANDLE ProcessHandle)
	{
		if (ProcessHandle == (HANDLE)(LONG_PTR)-1) return TRUE;
		PEPROCESS Process = NULL;
		if (!NT_SUCCESS(ObReferenceObjectByHandle(ProcessHandle, 0, *PsProcessType, KernelMode, (PVOID*)&Process, NULL)) || Process == NULL)
			return FALSE;
		BOOLEAN Result = (Process == PsGetCurrentProcess());
		ObDereferenceObject(Process);
		return Result;
	}

#pragma code_seg()
	static BOOLEAN GetThreadHandleInfo(HANDLE ThreadHandle, HANDLE* pTid, BOOLEAN* pIsCurrentProcess)
	{
		if (pTid) *pTid = NULL;
		if (pIsCurrentProcess) *pIsCurrentProcess = FALSE;
		if (ThreadHandle == (HANDLE)(LONG_PTR)-2)
		{
			if (pTid) *pTid = PsGetCurrentThreadId();
			if (pIsCurrentProcess) *pIsCurrentProcess = TRUE;
			return TRUE;
		}
		PETHREAD Thread = NULL;
		if (!NT_SUCCESS(ObReferenceObjectByHandle(ThreadHandle, 0, *PsThreadType, KernelMode, (PVOID*)&Thread, NULL)) || Thread == NULL)
			return FALSE;
		if (pTid) *pTid = PsGetThreadId(Thread);
		if (pIsCurrentProcess) *pIsCurrentProcess = (GetThreadProcess(Thread) == PsGetCurrentProcess());
		ObDereferenceObject(Thread);
		return TRUE;
	}

#pragma code_seg()
	static PVOID* DebugPortPtr(PEPROCESS Process)
	{
		if (Process == NULL || g_DH_ProcessDebugPortOffset == 0) return NULL;
		return (PVOID*)((PUCHAR)Process + g_DH_ProcessDebugPortOffset);
	}

	static VOID FixPeb(PEPROCESS Process)
	{
		if (Process == NULL || KeGetCurrentIrql() != PASSIVE_LEVEL) return;
		if (g_DH_DebugMask & 0x10) return;

		PPEB Peb = GetProcessPeb(Process);
		if (Peb == NULL) return;

		// The PEB is a user-mode address of the target process and the caller
		// may be running in another process context (create/attach), so attach
		// to the target before touching it.
		KAPC_STATE ApcState;
		KeStackAttachProcess((PRKPROCESS)Process, &ApcState);

		__try
		{
			// BeingDebugged
			*(UCHAR*)((PUCHAR)Peb + 2) = 0;
			// NtGlobalFlag: clear the debug heap bits (0x70)
			*(ULONG*)((PUCHAR)Peb + 0xBC) &= ~0x70UL;
			// Default heap flags
			PVOID Heap = *(PVOID*)((PUCHAR)Peb + 0x30);
			if (Heap != NULL)
			{
				if (g_DH_HeapFlagsOffset != 0)
					*(ULONG*)((PUCHAR)Heap + g_DH_HeapFlagsOffset) |= 2UL;
				if (g_DH_HeapForceFlagsOffset != 0)
					*(ULONG*)((PUCHAR)Heap + g_DH_HeapForceFlagsOffset) = 0;
			}
		}
		__except (EXCEPTION_EXECUTE_HANDLER)
		{
		}

		KeUnstackDetachProcess(&ApcState);
	}

#pragma code_seg()
	static VOID BreakWorker(PVOID Context)
	{
		PEPROCESS Process = (PEPROCESS)Context;
		if (Process != NULL)
		{
			if (pPsSuspendProcess) pPsSuspendProcess(Process);
			HANDLE hThread = NULL, hThreadId = NULL;
			CreateUserThread(Process, (PUSER_THREAD_START_ROUTINE)ntdll_DbgBreakPoint, NULL, &hThread, &hThreadId);
			if (pPsResumeProcess) pPsResumeProcess(Process);
			if (hThread) ZwClose(hThread);
			ObDereferenceObject(Process);
		}
		PsTerminateSystemThread(STATUS_SUCCESS);
	}

#pragma code_seg()
	static VOID QueueInitialBreak(PEPROCESS Process)
	{
		if (g_DH_DebugMask & 0x100) return;
		if (Process == NULL || ntdll_DbgBreakPoint == NULL || pPsSuspendProcess == NULL || pPsResumeProcess == NULL) return;

		ObReferenceObject(Process);
		HANDLE hThread = NULL;
		OBJECT_ATTRIBUTES oa;
		InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
		NTSTATUS Status = PsCreateSystemThread(&hThread, THREAD_ALL_ACCESS, &oa, NULL, NULL, BreakWorker, Process);
		if (NT_SUCCESS(Status))
		{
			ZwClose(hThread);
		}
		else
		{
			ObDereferenceObject(Process);
		}
	}

#pragma code_seg()
	static VOID ExecuteInitialBreak(PEPROCESS Process)
	{
		if (g_DH_DebugMask & 0x100) return;
		if (Process == NULL || ntdll_DbgBreakPoint == NULL || !AreDebugHideVectorsReady()) return;

		HANDLE Pid = PsGetProcessId(Process);
		BOOLEAN ShouldIssue = FALSE;
		KIRQL OldIrql;

		KeAcquireSpinLock(&g_Lock, &OldIrql);
		for (SIZE_TYPE i = 0; i < g_Bindings->Length(); ++i)
		{
			DH_BINDING& item = (*g_Bindings)[i];
			if (item.Pid == Pid)
			{
				if (!item.InitialBreakIssued)
				{
					item.InitialBreakIssued = TRUE;
					ShouldIssue = TRUE;
				}
				break;
			}
		}
		KeReleaseSpinLock(&g_Lock, OldIrql);

		if (!ShouldIssue) return;

		// Do not call CreateUserThread synchronously from the Dbgk creation
		// callbacks. The target can still be in process creation, and the wait
		// inside CreateUserThread can deadlock the debugger connection. The
		// worker runs CreateUserThread after this callback has returned.
		QueueInitialBreak(Process);
	}

	// ---------- handlers ----------

#pragma code_seg()
	static NTSTATUS NTAPI DH_SetProcessDebugObjectHandler(PEPROCESS Process, PDEBUG_OBJECT DebugObject, NTSTATUS MsgStatus, PETHREAD LastThread)
	{
		NTSTATUS Status = pCaller_SetProcessDebugObject(Process, DebugObject, MsgStatus, LastThread);
		if (NT_SUCCESS(Status) && Process != NULL && DebugObject != NULL)
		{
			Bind(PsGetProcessId(Process), DebugObject);
			// Do not clear DebugPort yet. DbgEng must receive CREATE_PROCESS and
			// the initial module events before the port is hidden; otherwise it
			// sees debug events for an unknown process. The port is hidden after
			// the first forwarded breakpoint in DH_ForwardExceptionHandler.
			FixPeb(Process);
			ExecuteInitialBreak(Process);
		}
		return Status;
	}

#pragma code_seg()
	static NTSTATUS NTAPI DH_CopyProcessDebugPortHandler(PEPROCESS Process, PEPROCESS ParentProcess, PVOID DebugObject, PBOOLEAN pInherited)
	{
		NTSTATUS Status = pCaller_CopyProcessDebugPort(Process, ParentProcess, DebugObject, pInherited);
		if (NT_SUCCESS(Status) && Process != NULL && DebugObject != NULL)
		{
			Bind(PsGetProcessId(Process), (PDEBUG_OBJECT)DebugObject);
			// Keep the port valid until the process's initial breakpoint. The
			// loader/attach path provides that breakpoint; creating an extra
			// break thread here can generate debug events before CREATE_PROCESS
			// is queued and trigger DbgEng's unknown-process failure.
			FixPeb(Process);
			ExecuteInitialBreak(Process);
		}
		return Status;
	}

#pragma code_seg()
	static NTSTATUS NTAPI DH_ClearProcessDebugObjectHandler(PEPROCESS Process, PDEBUG_OBJECT DebugObject)
	{
		BOOLEAN Restored = FALSE;
		PVOID* pDebugPort = (Process != NULL) ? DebugPortPtr(Process) : NULL;
		HANDLE Pid = (Process != NULL) ? PsGetProcessId(Process) : NULL;
		PDEBUG_OBJECT BoundObject = NULL;
		BOOLEAN HadBinding = (Process != NULL && Lookup(Pid, &BoundObject));
		BOOLEAN MatchedBinding = FALSE;

		if (Process != NULL && DebugObject != NULL && pDebugPort != NULL)
		{
			MatchedBinding = HadBinding && BoundObject == DebugObject;
			if (MatchedBinding && *pDebugPort == NULL)
			{
				*pDebugPort = (PVOID)DebugObject;
				Restored = TRUE;
			}
		}

		NTSTATUS Status = pCaller_ClearProcessDebugObject(Process, DebugObject);

		if (Restored && pDebugPort != NULL) *pDebugPort = NULL;

		if (Process != NULL) Unbind(Pid);
		return Status;
	}

#pragma code_seg()
	static VOID NTAPI DH_CreateThreadHandler(PETHREAD Thread)
	{
		PEPROCESS Process = (Thread != NULL) ? GetThreadProcess(Thread) : PsGetCurrentProcess();
		PVOID* pDebugPort = DebugPortPtr(Process);
		BOOLEAN Restored = FALSE;

		if (pDebugPort != NULL && *pDebugPort == NULL)
		{
			PDEBUG_OBJECT Object = NULL;
			if (Lookup(PsGetProcessId(Process), &Object))
			{
				*pDebugPort = (PVOID)Object;
				Restored = TRUE;
			}
		}

		pCaller_CreateThread(Thread);
		if (Restored) *pDebugPort = NULL;
	}

#pragma code_seg()
	static VOID NTAPI DH_ExitThreadHandler(ULONG ExitStatus)
	{
		PEPROCESS Process = PsGetCurrentProcess();
		HANDLE Pid = PsGetProcessId(Process);
		PVOID* pDebugPort = DebugPortPtr(Process);
		BOOLEAN Restored = FALSE;
		PDEBUG_OBJECT BoundObject = NULL;
		BOOLEAN HadBinding = Lookup(Pid, &BoundObject);

		if (pDebugPort != NULL && *pDebugPort == NULL && HadBinding)
		{
			*pDebugPort = (PVOID)BoundObject;
			Restored = TRUE;
		}

		pCaller_ExitThread(ExitStatus);
		if (Restored) *pDebugPort = NULL;
	}

#pragma code_seg()
	static VOID NTAPI DH_ExitProcessHandler(NTSTATUS ExitStatus)
	{
		PEPROCESS Process = PsGetCurrentProcess();
		HANDLE Pid = PsGetProcessId(Process);
		PVOID* pDebugPort = DebugPortPtr(Process);
		PDEBUG_OBJECT BoundObject = NULL;
		BOOLEAN HadBinding = Lookup(Pid, &BoundObject);
		BOOLEAN Restored = FALSE;

		if (pDebugPort != NULL && *pDebugPort == NULL && HadBinding)
		{
			*pDebugPort = (PVOID)BoundObject;
			Restored = TRUE;
		}

		pCaller_ExitProcess(ExitStatus);
		if (Restored) *pDebugPort = NULL;

		Unbind(Pid);
	}

#pragma code_seg()
	static VOID NTAPI DH_MapViewOfSectionHandler(PEPROCESS Process, PVOID SectionObject, PVOID BaseAddress)
	{
		PVOID* pDebugPort = DebugPortPtr(Process);
		BOOLEAN Restored = FALSE;

		if (pDebugPort != NULL && *pDebugPort == NULL)
		{
			PDEBUG_OBJECT Object = NULL;
			if (Lookup(PsGetProcessId(Process), &Object))
			{
				*pDebugPort = (PVOID)Object;
				Restored = TRUE;
			}
		}

		pCaller_MapViewOfSection(Process, SectionObject, BaseAddress);
		if (Restored) *pDebugPort = NULL;
	}

#pragma code_seg()
	static VOID NTAPI DH_UnMapViewOfSectionHandler(PEPROCESS Process, PVOID BaseAddress)
	{
		PVOID* pDebugPort = DebugPortPtr(Process);
		BOOLEAN Restored = FALSE;

		if (pDebugPort != NULL && *pDebugPort == NULL)
		{
			PDEBUG_OBJECT Object = NULL;
			if (Lookup(PsGetProcessId(Process), &Object))
			{
				*pDebugPort = (PVOID)Object;
				Restored = TRUE;
			}
		}

		pCaller_UnMapViewOfSection(Process, BaseAddress);
		if (Restored) *pDebugPort = NULL;
	}

#pragma code_seg()
	static BOOLEAN NTAPI DH_ForwardExceptionHandler(PEXCEPTION_RECORD ExceptionRecord, BOOLEAN DebugException, BOOLEAN SecondChance)
	{
		PEPROCESS Process = PsGetCurrentProcess();
		PVOID* pDebugPort = DebugPortPtr(Process);
		BOOLEAN Restored = FALSE;

		if (pDebugPort != NULL && *pDebugPort == NULL)
		{
			PDEBUG_OBJECT Object = NULL;
			if (Lookup(PsGetProcessId(Process), &Object))
			{
				*pDebugPort = (PVOID)Object;
				Restored = TRUE;
			}
		}

		BOOLEAN Result = pCaller_ForwardException(ExceptionRecord, DebugException, SecondChance);

		if (Restored)
		{
			*pDebugPort = NULL;
		}
		else if (pDebugPort != NULL && *pDebugPort != NULL &&
			!(g_DH_DebugMask & 0x80) &&
			ExceptionRecord != NULL &&
			ExceptionRecord->ExceptionCode == STATUS_BREAKPOINT)
		{
			// The initial breakpoint has now been queued for the debugger.
			// Only hide DebugPort after this point so CREATE_PROCESS and the
			// initial module events are delivered to DbgEng first.
			PDEBUG_OBJECT BoundObject = NULL;
			if (Lookup(PsGetProcessId(Process), &BoundObject))
			{
				*pDebugPort = NULL;
			}
		}
		return Result;
	}

#pragma code_seg()
	static NTSTATUS NTAPI DH_NtDebugActiveProcessHandler(HANDLE ProcessHandle, HANDLE DebugObjectHandle)
	{
		NTSTATUS Status = pCaller_NtDebugActiveProcess(ProcessHandle, DebugObjectHandle);
		if (NT_SUCCESS(Status))
		{
			PEPROCESS Process = NULL;
			if (NT_SUCCESS(ObReferenceObjectByHandle(ProcessHandle, 0, *PsProcessType, KernelMode, (PVOID*)&Process, NULL)) && Process != NULL)
			{
				PVOID* pDebugPort = DebugPortPtr(Process);
				PDEBUG_OBJECT Object = (pDebugPort != NULL) ? (PDEBUG_OBJECT)*pDebugPort : NULL;
				if (Object != NULL)
				{
					Bind(PsGetProcessId(Process), Object);
					FixPeb(Process);
					// The original NtDebugActiveProcess call has already queued the
					// fake CREATE_PROCESS/thread/module events. Keep the port valid
					// until the injected initial-break exception is forwarded.
					ExecuteInitialBreak(Process);
				}
				ObDereferenceObject(Process);
			}
		}
		return Status;
	}

#pragma code_seg()
	static NTSTATUS NTAPI DH_NtQueryInformationProcessHandler(HANDLE ProcessHandle, ULONG ProcessInformationClass, PVOID ProcessInformation, ULONG ProcessInformationLength, PULONG ReturnLength)
	{
		if (g_DH_DebugMask & 2) return pCaller_NtQueryInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength, ReturnLength);
		PDEBUG_OBJECT BoundObject = NULL;
		if (!IsCurrentBound(&BoundObject))
			return pCaller_NtQueryInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength, ReturnLength);

		if (IsCurrentProcessHandle(ProcessHandle))
		{
			if (ProcessInformationClass == 0x1E)
			{
				if (ProcessInformation != NULL && ProcessInformationLength == sizeof(HANDLE))
				{
					// Let the real kernel validate handle access and buffer alignment first.
					NTSTATUS ProbeStatus = pCaller_NtQueryInformationProcess(ProcessHandle, 7, ProcessInformation, sizeof(HANDLE), ReturnLength);
					if (!NT_SUCCESS(ProbeStatus))
						return ProbeStatus;
					*(PHANDLE)ProcessInformation = NULL;
					if (ReturnLength != NULL) *ReturnLength = sizeof(HANDLE);
					return STATUS_PORT_NOT_SET;
				}
			}
			else if (ProcessInformationClass == 7)
			{
				NTSTATUS Status = pCaller_NtQueryInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength, ReturnLength);
				if (NT_SUCCESS(Status) && ProcessInformation != NULL && ProcessInformationLength >= sizeof(ULONG_PTR))
					*(PULONG_PTR)ProcessInformation = 0;
				return Status;
			}
			else if (ProcessInformationClass == 0x1F)
			{
				NTSTATUS Status = pCaller_NtQueryInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength, ReturnLength);
				if (NT_SUCCESS(Status) && ProcessInformation != NULL && ProcessInformationLength >= sizeof(ULONG))
					*(PULONG)ProcessInformation = 1;
				return Status;
			}
		}

		NTSTATUS Status = pCaller_NtQueryInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength, ReturnLength);
		if (NT_SUCCESS(Status) && ProcessInformationClass == 0 && ProcessInformation != NULL && ProcessInformationLength >= sizeof(PROCESS_BASIC_INFORMATION))
		{
			PPROCESS_BASIC_INFORMATION BasicInfo = (PPROCESS_BASIC_INFORMATION)ProcessInformation;
			if (BasicInfo->UniqueProcessId == (ULONG_PTR)PsGetCurrentProcessId())
				BasicInfo->InheritedFromUniqueProcessId = (ULONG_PTR)PsGetProcessId(PsInitialSystemProcess);
		}
		return Status;
	}

#pragma code_seg()
	static NTSTATUS NTAPI DH_NtQueryInformationThreadHandler(HANDLE ThreadHandle, ULONG ThreadInformationClass, PVOID ThreadInformation, ULONG ThreadInformationLength, PULONG ReturnLength)
	{
		if (g_DH_DebugMask & 4) return pCaller_NtQueryInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength, ReturnLength);
		NTSTATUS Status = pCaller_NtQueryInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength, ReturnLength);
		if (NT_SUCCESS(Status) && ThreadInformationClass == 0x11 && ThreadInformation != NULL && ThreadInformationLength >= sizeof(UCHAR))
		{
			PDEBUG_OBJECT BoundObject = NULL;
			if (IsCurrentBound(&BoundObject))
			{
				HANDLE ThreadId = NULL;
				BOOLEAN IsCurrent = FALSE;
				if (GetThreadHandleInfo(ThreadHandle, &ThreadId, &IsCurrent) && IsCurrent)
				{
					if (IsHiddenThread(PsGetCurrentProcessId(), ThreadId))
						*(PUCHAR)ThreadInformation = 1;
				}
			}
		}
		return Status;
	}

#pragma code_seg()
	static NTSTATUS NTAPI DH_NtSetInformationThreadHandler(HANDLE ThreadHandle, ULONG ThreadInformationClass, PVOID ThreadInformation, ULONG ThreadInformationLength)
	{
		if (g_DH_DebugMask & 4) return pCaller_NtSetInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength);
		if (ThreadInformationClass == 0x11 && ThreadInformationLength == 0)
		{
			PDEBUG_OBJECT BoundObject = NULL;
			if (IsCurrentBound(&BoundObject))
			{
				HANDLE ThreadId = NULL;
				BOOLEAN IsCurrent = FALSE;
				if (GetThreadHandleInfo(ThreadHandle, &ThreadId, &IsCurrent) && IsCurrent)
				{
					RecordHiddenThread(PsGetCurrentProcessId(), ThreadId);
					return STATUS_SUCCESS;
				}
			}
		}
		return pCaller_NtSetInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength);
	}

#pragma code_seg()
	static NTSTATUS NTAPI DH_NtQueryObjectHandler(HANDLE Handle, ULONG ObjectInformationClass, PVOID ObjectInformation, ULONG ObjectInformationLength, PULONG ReturnLength)
	{
		if (g_DH_DebugMask & 0x20) return pCaller_NtQueryObject(Handle, ObjectInformationClass, ObjectInformation, ObjectInformationLength, ReturnLength);

		NTSTATUS Status = pCaller_NtQueryObject(Handle, ObjectInformationClass, ObjectInformation, ObjectInformationLength, ReturnLength);
		PDEBUG_OBJECT BoundObject = NULL;

		if (NT_SUCCESS(Status) && ObjectInformationClass == 2 && ObjectInformation != NULL && ObjectInformationLength >= sizeof(UNICODE_STRING) && IsCurrentBound(&BoundObject))
		{
			__try
			{
				typedef struct _DH_OBJECT_TYPE_INFORMATION { UNICODE_STRING TypeName; } DH_OBJECT_TYPE_INFORMATION;
				DH_OBJECT_TYPE_INFORMATION* TypeInfo = (DH_OBJECT_TYPE_INFORMATION*)ObjectInformation;

				// Capture the user-mode UNICODE_STRING once. Never compare against
				// TypeInfo->TypeName directly: the user buffer can be modified or
				// unmapped concurrently, and RtlEqualUnicodeString would then read
				// an attacker-controlled pointer.
				UNICODE_STRING TypeName;
				RtlCopyMemory(&TypeName, &TypeInfo->TypeName, sizeof(TypeName));

				PUCHAR Buffer = (PUCHAR)TypeName.Buffer;
				USHORT Length = TypeName.Length;

				ULONG_PTR ObjectAddr = (ULONG_PTR)ObjectInformation;
				ULONG_PTR BufferAddr = (ULONG_PTR)Buffer;
				ULONG_PTR ObjectEnd = ObjectAddr + ObjectInformationLength;
				BOOLEAN Valid = FALSE;

				if (Buffer != NULL && ObjectAddr < 0x00007FFFFFFFFFFFULL && BufferAddr < 0x00007FFFFFFFFFFFULL && ObjectEnd >= ObjectAddr)
				{
					if (BufferAddr >= ObjectAddr && BufferAddr + Length >= BufferAddr && BufferAddr + Length <= ObjectEnd)
						Valid = TRUE;
				}

				if (Valid)
				{
					static const WCHAR DebugObjectString[] = L"DebugObject";
					UNICODE_STRING DebugObjectName;
					RtlInitUnicodeString(&DebugObjectName, DebugObjectString);

					if (TypeName.Length == DebugObjectName.Length)
					{
						WCHAR CapturedName[(sizeof(DebugObjectString) / sizeof(DebugObjectString[0])) - 1];
						UNICODE_STRING CapturedNameString;

						ProbeForRead(TypeName.Buffer, TypeName.Length, sizeof(WCHAR));
						RtlCopyMemory(CapturedName, TypeName.Buffer, TypeName.Length);

						CapturedNameString.Length = TypeName.Length;
						CapturedNameString.MaximumLength = TypeName.Length;
						CapturedNameString.Buffer = CapturedName;

						if (RtlEqualUnicodeString(&CapturedNameString, &DebugObjectName, TRUE))
						{
							static const WCHAR FakeName[] = L"YCData";
							USHORT FakeLength = (USHORT)(6 * sizeof(WCHAR));
							if (TypeName.MaximumLength >= FakeLength)
							{
								ProbeForWrite(TypeName.Buffer, FakeLength, sizeof(WCHAR));
								RtlCopyMemory(TypeName.Buffer, FakeName, FakeLength);

								UNICODE_STRING FakeTypeName = TypeName;
								FakeTypeName.Length = FakeLength;
								FakeTypeName.MaximumLength = FakeLength;
								RtlCopyMemory(&TypeInfo->TypeName, &FakeTypeName, sizeof(FakeTypeName));
							}
						}
					}
				}
			}
			__except (EXCEPTION_EXECUTE_HANDLER)
			{
			}
		}
		return Status;
	}

#pragma code_seg()
	static NTSTATUS NTAPI DH_NtCloseHandler(HANDLE Handle)
	{
		if (KeGetCurrentIrql() > APC_LEVEL)
			return pCaller_NtClose(Handle);
		if (g_DH_DebugMask & 1)
			return pCaller_NtClose(Handle);

		PDEBUG_OBJECT BoundObject = NULL;
		if (IsCurrentBound(&BoundObject))
		{
			// NtQueryObject would probe our kernel stack buffer as user memory
			// (PreviousMode is still UserMode here), so validate the handle
			// through the object manager instead and let the original NtClose
			// handle valid handles (including ProtectFromClose) normally.
			PVOID Object = NULL;
			if (!NT_SUCCESS(ObReferenceObjectByHandle(Handle, 0, NULL, KernelMode, &Object, NULL)))
				return STATUS_INVALID_HANDLE;
			if (Object != NULL)
				ObDereferenceObject(Object);
		}
		return pCaller_NtClose(Handle);
	}

#pragma code_seg()
	static NTSTATUS NTAPI DH_NtTerminateProcessHandler(HANDLE ProcessHandle, NTSTATUS ExitStatus)
	{
		PEPROCESS Process = NULL;
		BOOLEAN Referenced = FALSE;
		HANDLE Pid = NULL;
		BOOLEAN HadBinding = FALSE;

		if (ProcessHandle == (HANDLE)-1)
		{
			Process = PsGetCurrentProcess();
		}
		else if (NT_SUCCESS(ObReferenceObjectByHandle(ProcessHandle, 0, *PsProcessType, KernelMode, (PVOID*)&Process, NULL)) && Process != NULL)
		{
			Referenced = TRUE;
		}

		if (Process != NULL)
		{
			Pid = PsGetProcessId(Process);
			PVOID* pDebugPort = DebugPortPtr(Process);
			if (pDebugPort != NULL)
			{
				PDEBUG_OBJECT BoundObject = NULL;
				HadBinding = Lookup(Pid, &BoundObject);
				if (*pDebugPort == NULL && HadBinding)
				{
					*pDebugPort = (PVOID)BoundObject;
				}
			}
		}

		if (Referenced) ObDereferenceObject(Process);

		NTSTATUS Status = pCaller_NtTerminateProcess(ProcessHandle, ExitStatus);

		if (Pid != NULL)
		{
			Unbind(Pid);
		}
		return Status;
	}
#pragma code_seg("PAGE")

#pragma code_seg()
static NTSTATUS NTAPI DH_NtProtectVirtualMemoryHandler(
	_In_ HANDLE ProcessHandle,
	_Inout_ PVOID* BaseAddress,
	_Inout_ PSIZE_T RegionSize,
	_In_ ULONG NewProtect,
	_Out_ PULONG OldProtect)
{
	NTSTATUS status = pCaller_NtProtectVirtualMemory(
		ProcessHandle,
		BaseAddress,
		RegionSize,
		NewProtect,
		OldProtect);

	// DbgHide bit 0x200 disables this guard-page hiding.
	if (NT_SUCCESS(status) && OldProtect != NULL &&
		ExGetPreviousMode() == UserMode && !(g_DH_DebugMask & 0x200))
	{
		__try
		{
			const ULONG oldProtect = *OldProtect;
			if (oldProtect & PAGE_GUARD)
			{
				*OldProtect = oldProtect & ~PAGE_GUARD;
			}
		}
		__except (EXCEPTION_EXECUTE_HANDLER)
		{
		}
	}

	return status;
}
#pragma code_seg("PAGE")

	void Install(GlobalManager* pGlobalManager)
	{
		KdPrint(("[LzyDebugger][Intel][DH] Install enter\n"));
		if (!g_DebugHideMainInstalled)
		{
			g_DebugHideMainInstalled = TRUE;
			if (!g_DebugHideVectorsInited)
			{
				KeInitializeSpinLock(&g_Lock);
				KeInitializeSpinLock(&g_HiddenThreadLock);

				g_Bindings = (DH_BINDING_VECTOR*)g_BindingVectorStorage;
				CallConstructor(g_Bindings);
				g_Bindings->SetCapacity(32);

				g_HiddenThreads = (DH_HIDDEN_THREAD_VECTOR*)g_HiddenThreadVectorStorage;
				CallConstructor(g_HiddenThreads);
				g_HiddenThreads->SetCapacity(64);

				g_DebugHideVectorsInited = TRUE;
			}
		}
		if (g_DH_NtClose == NULL)
		{
			UNICODE_STRING CloseName;
			RtlInitUnicodeString(&CloseName, L"NtClose");
			g_DH_NtClose = MmGetSystemRoutineAddress(&CloseName);
		}

		if (g_DH_SetProcessDebugObject != 0) {
			pOld_SetProcessDebugObject = (PDbgkpSetProcessDebugObject)g_DH_SetProcessDebugObject; pCaller_SetProcessDebugObject = (PDbgkpSetProcessDebugObject)pGlobalManager->functionCallerManager.GetFunctionCaller(g_DH_SetProcessDebugObject); 
			EptHookRecord Record = {}; 
			Record.pOriginVirtAddr = g_DH_SetProcessDebugObject; 
			Record.pGotoVirtAddr = (PVOID)DH_SetProcessDebugObjectHandler; 
			NTSTATUS HookStatus = (pGlobalManager)->eptHookManager.AddHook(Record);
			KdPrint(("[LzyDebugger][Intel][DH] SetProcessDebugObject target=%p caller=%p handler=%p status=0x%08X\n", Record.pOriginVirtAddr, pCaller_SetProcessDebugObject, Record.pGotoVirtAddr, HookStatus));
		};
		if (g_DH_CopyProcessDebugPort != 0) {
			pOld_CopyProcessDebugPort = (PDbgkCopyProcessDebugPort)g_DH_CopyProcessDebugPort; pCaller_CopyProcessDebugPort = (PDbgkCopyProcessDebugPort)pGlobalManager->functionCallerManager.GetFunctionCaller(g_DH_CopyProcessDebugPort); 
			EptHookRecord Record = {}; 
			Record.pOriginVirtAddr = g_DH_CopyProcessDebugPort; 
			Record.pGotoVirtAddr = (PVOID)DH_CopyProcessDebugPortHandler; 
			NTSTATUS HookStatus = (pGlobalManager)->eptHookManager.AddHook(Record);
			KdPrint(("[LzyDebugger][Intel][DH] CopyProcessDebugPort target=%p caller=%p handler=%p status=0x%08X\n", Record.pOriginVirtAddr, pCaller_CopyProcessDebugPort, Record.pGotoVirtAddr, HookStatus));
		};
		if (g_DH_ClearProcessDebugObject != 0) {
			pOld_ClearProcessDebugObject = (PDbgkClearProcessDebugObject)g_DH_ClearProcessDebugObject; 
			pCaller_ClearProcessDebugObject = (PDbgkClearProcessDebugObject)pGlobalManager->functionCallerManager.GetFunctionCaller(g_DH_ClearProcessDebugObject); 
			EptHookRecord Record = {}; 
			Record.pOriginVirtAddr = g_DH_ClearProcessDebugObject; 
			Record.pGotoVirtAddr = (PVOID)DH_ClearProcessDebugObjectHandler; 
			NTSTATUS HookStatus = (pGlobalManager)->eptHookManager.AddHook(Record);
			KdPrint(("[LzyDebugger][Intel][DH] ClearProcessDebugObject target=%p caller=%p handler=%p status=0x%08X\n", Record.pOriginVirtAddr, pCaller_ClearProcessDebugObject, Record.pGotoVirtAddr, HookStatus));
		};
		if (g_DH_CreateThread != 0) {
			pOld_CreateThread = (PDbgkCreateThread)g_DH_CreateThread; 
			pCaller_CreateThread = (PDbgkCreateThread)pGlobalManager->functionCallerManager.GetFunctionCaller(g_DH_CreateThread); 
			EptHookRecord Record = {}; 
			Record.pOriginVirtAddr = g_DH_CreateThread; 
			Record.pGotoVirtAddr = (PVOID)DH_CreateThreadHandler; 
			NTSTATUS HookStatus = (pGlobalManager)->eptHookManager.AddHook(Record);
			KdPrint(("[LzyDebugger][Intel][DH] CreateThread target=%p caller=%p handler=%p status=0x%08X\n", Record.pOriginVirtAddr, pCaller_CreateThread, Record.pGotoVirtAddr, HookStatus));
		};
		if (g_DH_ExitThread != 0) {
			pOld_ExitThread = (PDbgkExitThread)g_DH_ExitThread; 
			pCaller_ExitThread = (PDbgkExitThread)pGlobalManager->functionCallerManager.GetFunctionCaller(g_DH_ExitThread); 
			EptHookRecord Record = {}; 
			Record.pOriginVirtAddr = g_DH_ExitThread; 
			Record.pGotoVirtAddr = (PVOID)DH_ExitThreadHandler; 
			NTSTATUS HookStatus = (pGlobalManager)->eptHookManager.AddHook(Record);
			KdPrint(("[LzyDebugger][Intel][DH] ExitThread target=%p caller=%p handler=%p status=0x%08X\n", Record.pOriginVirtAddr, pCaller_ExitThread, Record.pGotoVirtAddr, HookStatus));
		};
		if (g_DH_ExitProcess != 0) {
			pOld_ExitProcess = (PDbgkExitProcess)g_DH_ExitProcess; 
			pCaller_ExitProcess = (PDbgkExitProcess)pGlobalManager->functionCallerManager.GetFunctionCaller(g_DH_ExitProcess); 
			EptHookRecord Record = {}; 
			Record.pOriginVirtAddr = g_DH_ExitProcess; 
			Record.pGotoVirtAddr = (PVOID)DH_ExitProcessHandler; 
			NTSTATUS HookStatus = (pGlobalManager)->eptHookManager.AddHook(Record);
			KdPrint(("[LzyDebugger][Intel][DH] ExitProcess target=%p caller=%p handler=%p status=0x%08X\n", Record.pOriginVirtAddr, pCaller_ExitProcess, Record.pGotoVirtAddr, HookStatus));
		};
		if (g_DH_MapViewOfSection != 0) {
			pOld_MapViewOfSection = (PDbgkMapViewOfSection)g_DH_MapViewOfSection; pCaller_MapViewOfSection = (PDbgkMapViewOfSection)pGlobalManager->functionCallerManager.GetFunctionCaller(g_DH_MapViewOfSection); 
			EptHookRecord Record = {}; 
			Record.pOriginVirtAddr = g_DH_MapViewOfSection; 
			Record.pGotoVirtAddr = (PVOID)DH_MapViewOfSectionHandler; 
			NTSTATUS HookStatus = (pGlobalManager)->eptHookManager.AddHook(Record);
			KdPrint(("[LzyDebugger][Intel][DH] MapViewOfSection target=%p caller=%p handler=%p status=0x%08X\n", Record.pOriginVirtAddr, pCaller_MapViewOfSection, Record.pGotoVirtAddr, HookStatus));
		};
		if (g_DH_UnMapViewOfSection != 0) {
			pOld_UnMapViewOfSection = (PDbgkUnMapViewOfSection)g_DH_UnMapViewOfSection; pCaller_UnMapViewOfSection = (PDbgkUnMapViewOfSection)pGlobalManager->functionCallerManager.GetFunctionCaller(g_DH_UnMapViewOfSection); 
			EptHookRecord Record = {}; 
			Record.pOriginVirtAddr = g_DH_UnMapViewOfSection; 
			Record.pGotoVirtAddr = (PVOID)DH_UnMapViewOfSectionHandler; 
			NTSTATUS HookStatus = (pGlobalManager)->eptHookManager.AddHook(Record);
			KdPrint(("[LzyDebugger][Intel][DH] UnMapViewOfSection target=%p caller=%p handler=%p status=0x%08X\n", Record.pOriginVirtAddr, pCaller_UnMapViewOfSection, Record.pGotoVirtAddr, HookStatus));
		};
		if (g_DH_ForwardException != 0) {
			pOld_ForwardException = (PDbgkForwardException)g_DH_ForwardException;
			pCaller_ForwardException = (PDbgkForwardException)pGlobalManager->functionCallerManager.GetFunctionCaller(g_DH_ForwardException); 
			EptHookRecord Record = {}; 
			Record.pOriginVirtAddr = g_DH_ForwardException; 
			Record.pGotoVirtAddr = (PVOID)DH_ForwardExceptionHandler; 
			NTSTATUS HookStatus = (pGlobalManager)->eptHookManager.AddHook(Record);
			KdPrint(("[LzyDebugger][Intel][DH] ForwardException target=%p caller=%p handler=%p status=0x%08X\n", Record.pOriginVirtAddr, pCaller_ForwardException, Record.pGotoVirtAddr, HookStatus));
		};
		if (g_DH_NtDebugActiveProcess != 0) {
			pOld_NtDebugActiveProcess = (PNtDebugActiveProcess)g_DH_NtDebugActiveProcess;
			pCaller_NtDebugActiveProcess = (PNtDebugActiveProcess)pGlobalManager->functionCallerManager.GetFunctionCaller(g_DH_NtDebugActiveProcess); 
			EptHookRecord Record = {}; 
			Record.pOriginVirtAddr = g_DH_NtDebugActiveProcess; 
			Record.pGotoVirtAddr = (PVOID)DH_NtDebugActiveProcessHandler; 
			NTSTATUS HookStatus = (pGlobalManager)->eptHookManager.AddHook(Record);
			KdPrint(("[LzyDebugger][Intel][DH] NtDebugActiveProcess target=%p caller=%p handler=%p status=0x%08X\n", Record.pOriginVirtAddr, pCaller_NtDebugActiveProcess, Record.pGotoVirtAddr, HookStatus));
		};
		if (g_DH_NtQueryInformationProcess != 0) {
			pOld_NtQueryInformationProcess = (PNtQueryInformationProcess)g_DH_NtQueryInformationProcess; 
			pCaller_NtQueryInformationProcess = (PNtQueryInformationProcess)pGlobalManager->functionCallerManager.GetFunctionCaller(g_DH_NtQueryInformationProcess); 
			EptHookRecord Record = {}; 
			Record.pOriginVirtAddr = g_DH_NtQueryInformationProcess; 
			Record.pGotoVirtAddr = (PVOID)DH_NtQueryInformationProcessHandler; 
			NTSTATUS HookStatus = (pGlobalManager)->eptHookManager.AddHook(Record);
			KdPrint(("[LzyDebugger][Intel][DH] NtQueryInformationProcess target=%p caller=%p handler=%p status=0x%08X\n", Record.pOriginVirtAddr, pCaller_NtQueryInformationProcess, Record.pGotoVirtAddr, HookStatus));
		};
		if (g_DH_NtQueryInformationThread != 0) {
			pOld_NtQueryInformationThread = (PNtQueryInformationThread)g_DH_NtQueryInformationThread;
			pCaller_NtQueryInformationThread = (PNtQueryInformationThread)pGlobalManager->functionCallerManager.GetFunctionCaller(g_DH_NtQueryInformationThread); 
			EptHookRecord Record = {}; 
			Record.pOriginVirtAddr = g_DH_NtQueryInformationThread; 
			Record.pGotoVirtAddr = (PVOID)DH_NtQueryInformationThreadHandler; 
			NTSTATUS HookStatus = (pGlobalManager)->eptHookManager.AddHook(Record);
			KdPrint(("[LzyDebugger][Intel][DH] NtQueryInformationThread target=%p caller=%p handler=%p status=0x%08X\n", Record.pOriginVirtAddr, pCaller_NtQueryInformationThread, Record.pGotoVirtAddr, HookStatus));
		};
		if (g_DH_NtSetInformationThread != 0) {
			pOld_NtSetInformationThread = (PNtSetInformationThread)g_DH_NtSetInformationThread; 
			pCaller_NtSetInformationThread = (PNtSetInformationThread)pGlobalManager->functionCallerManager.GetFunctionCaller(g_DH_NtSetInformationThread); 
			EptHookRecord Record = {}; 
			Record.pOriginVirtAddr = g_DH_NtSetInformationThread; 
			Record.pGotoVirtAddr = (PVOID)DH_NtSetInformationThreadHandler; 
			NTSTATUS HookStatus = (pGlobalManager)->eptHookManager.AddHook(Record);
			KdPrint(("[LzyDebugger][Intel][DH] NtSetInformationThread target=%p caller=%p handler=%p status=0x%08X\n", Record.pOriginVirtAddr, pCaller_NtSetInformationThread, Record.pGotoVirtAddr, HookStatus));
		};
		if (g_DH_NtQueryObject != 0) {
			pOld_NtQueryObject = (PNtQueryObject)g_DH_NtQueryObject; 
			pCaller_NtQueryObject = (PNtQueryObject)pGlobalManager->functionCallerManager.GetFunctionCaller(g_DH_NtQueryObject); 
			EptHookRecord Record = {}; 
			Record.pOriginVirtAddr = g_DH_NtQueryObject; 
			Record.pGotoVirtAddr = (PVOID)DH_NtQueryObjectHandler; 
			NTSTATUS HookStatus = (pGlobalManager)->eptHookManager.AddHook(Record);
			KdPrint(("[LzyDebugger][Intel][DH] NtQueryObject target=%p caller=%p handler=%p status=0x%08X\n", Record.pOriginVirtAddr, pCaller_NtQueryObject, Record.pGotoVirtAddr, HookStatus));
		};
		if (g_DH_NtClose != 0) {
			pOld_NtClose = (PNtClose)g_DH_NtClose; 
			pCaller_NtClose = (PNtClose)pGlobalManager->functionCallerManager.GetFunctionCaller(g_DH_NtClose); 
			EptHookRecord Record = {}; 
			Record.pOriginVirtAddr = g_DH_NtClose; 
			Record.pGotoVirtAddr = (PVOID)DH_NtCloseHandler; 
			NTSTATUS HookStatus = (pGlobalManager)->eptHookManager.AddHook(Record);
			KdPrint(("[LzyDebugger][Intel][DH] NtClose target=%p caller=%p handler=%p status=0x%08X\n", Record.pOriginVirtAddr, pCaller_NtClose, Record.pGotoVirtAddr, HookStatus));
		};
		if (g_DH_NtTerminateProcess != 0) {
			pOld_NtTerminateProcess = (PNtTerminateProcess)g_DH_NtTerminateProcess;
			pCaller_NtTerminateProcess = (PNtTerminateProcess)pGlobalManager->functionCallerManager.GetFunctionCaller(g_DH_NtTerminateProcess); 
			EptHookRecord Record = {}; 
			Record.pOriginVirtAddr = g_DH_NtTerminateProcess; 
			Record.pGotoVirtAddr = (PVOID)DH_NtTerminateProcessHandler; 
			NTSTATUS HookStatus = (pGlobalManager)->eptHookManager.AddHook(Record);
			KdPrint(("[LzyDebugger][Intel][DH] NtTerminateProcess target=%p caller=%p handler=%p status=0x%08X\n", Record.pOriginVirtAddr, pCaller_NtTerminateProcess, Record.pGotoVirtAddr, HookStatus));
		};
		if (pOld_NtProtectVirtualMemory == NULL && pKeServiceDescriptorTable != NULL)
		{
			UINT32 Index = HookFunctionManager::GetSyscallIndex((char*)"NtProtectVirtualMemory");
			if (Index != (UINT32)-1)
			{
				PNtProtectVirtualMemory Old = (PNtProtectVirtualMemory)GetSubFunctionInSSDTByIndex(pKeServiceDescriptorTable, Index);
				if (Old != NULL)
				{
					PNtProtectVirtualMemory Caller = (PNtProtectVirtualMemory)pGlobalManager->functionCallerManager.GetFunctionCaller(Old);
					if (Caller != NULL)
					{
						EptHookRecord Record = {};
						Record.pOriginVirtAddr = Old;
						Record.pGotoVirtAddr = (PVOID)DH_NtProtectVirtualMemoryHandler;
						pOld_NtProtectVirtualMemory = Old;
						pCaller_NtProtectVirtualMemory = Caller;
						NTSTATUS HookStatus = pGlobalManager->eptHookManager.AddHook(Record);
						KdPrint(("[LzyDebugger][Intel][DH] NtProtectVirtualMemory target=%p caller=%p handler=%p status=0x%08X\n", Record.pOriginVirtAddr, Caller, Record.pGotoVirtAddr, HookStatus));
						if (!NT_SUCCESS(HookStatus))
						{
							pOld_NtProtectVirtualMemory = NULL;
							pCaller_NtProtectVirtualMemory = NULL;
							pGlobalManager->functionCallerManager.RemoveFunctionCaller(Old);
						}
					}
				}
			}
		}
	}

	void Uninstall(GlobalManager* pGlobalManager)
	{
		if (pOld_SetProcessDebugObject != NULL) {
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_SetProcessDebugObject); pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_SetProcessDebugObject); pOld_SetProcessDebugObject = NULL; 
			pCaller_SetProcessDebugObject = NULL;
		};
		if (pOld_CopyProcessDebugPort != NULL) {
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_CopyProcessDebugPort); pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_CopyProcessDebugPort); pOld_CopyProcessDebugPort = NULL; 
			pCaller_CopyProcessDebugPort = NULL;
		};
		if (pOld_ClearProcessDebugObject != NULL) {
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_ClearProcessDebugObject); pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_ClearProcessDebugObject); pOld_ClearProcessDebugObject = NULL; 
			pCaller_ClearProcessDebugObject = NULL;
		};
		if (pOld_CreateThread != NULL) {
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_CreateThread); pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_CreateThread); 
			pOld_CreateThread = NULL; 
			pCaller_CreateThread = NULL;
		};
		if (pOld_ExitThread != NULL) {
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_ExitThread); pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_ExitThread); 
			pOld_ExitThread = NULL; 
			pCaller_ExitThread = NULL;
		};
		if (pOld_ExitProcess != NULL) {
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_ExitProcess); pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_ExitProcess); 
			pOld_ExitProcess = NULL; 
			pCaller_ExitProcess = NULL;
		};
		if (pOld_MapViewOfSection != NULL) {
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_MapViewOfSection); pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_MapViewOfSection); 
			pOld_MapViewOfSection = NULL; 
			pCaller_MapViewOfSection = NULL;
		};
		if (pOld_UnMapViewOfSection != NULL) {
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_UnMapViewOfSection); pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_UnMapViewOfSection); 
			pOld_UnMapViewOfSection = NULL; 
			pCaller_UnMapViewOfSection = NULL;
		};
		if (pOld_ForwardException != NULL) {
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_ForwardException); pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_ForwardException); 
			pOld_ForwardException = NULL; 
			pCaller_ForwardException = NULL;
		};
		if (pOld_NtDebugActiveProcess != NULL) {
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_NtDebugActiveProcess); pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_NtDebugActiveProcess); 
			pOld_NtDebugActiveProcess = NULL; 
			pCaller_NtDebugActiveProcess = NULL;
		};
		if (pOld_NtQueryInformationProcess != NULL) {
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_NtQueryInformationProcess); pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_NtQueryInformationProcess); 
			pOld_NtQueryInformationProcess = NULL; 
			pCaller_NtQueryInformationProcess = NULL;
		};
		if (pOld_NtQueryInformationThread != NULL) {
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_NtQueryInformationThread); pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_NtQueryInformationThread); 
			pOld_NtQueryInformationThread = NULL;
			pCaller_NtQueryInformationThread = NULL;
		};
		if (pOld_NtSetInformationThread != NULL) {
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_NtSetInformationThread); pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_NtSetInformationThread); 
			pOld_NtSetInformationThread = NULL; 
			pCaller_NtSetInformationThread = NULL;
		};
		if (pOld_NtClose != NULL) {
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_NtClose); pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_NtClose); 
			pOld_NtClose = NULL; 
			pCaller_NtClose = NULL;
		};
		if (pOld_NtQueryObject != NULL) {
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_NtQueryObject); pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_NtQueryObject); 
			pOld_NtQueryObject = NULL; 
			pCaller_NtQueryObject = NULL;
		};
		if (pOld_NtTerminateProcess != NULL) {
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_NtTerminateProcess); pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_NtTerminateProcess); 
			pOld_NtTerminateProcess = NULL; 
			pCaller_NtTerminateProcess = NULL;
		};
		if (pOld_NtProtectVirtualMemory != NULL)
		{
			pGlobalManager->eptHookManager.RemoveHook(pOld_NtProtectVirtualMemory);
			pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_NtProtectVirtualMemory);
			pOld_NtProtectVirtualMemory = NULL;
			pCaller_NtProtectVirtualMemory = NULL;
		}
		if (g_DebugHideMainInstalled)
		{
			g_DebugHideMainInstalled = FALSE;
			if (!g_DebugHideWin32kInstalled)
				if (g_DebugHideVectorsInited)
				{
					if (g_Bindings != NULL)
					{
						CallDestroyer(g_Bindings);
						g_Bindings = NULL;
					}
					if (g_HiddenThreads != NULL)
					{
						CallDestroyer(g_HiddenThreads);
						g_HiddenThreads = NULL;
					}
					g_DebugHideVectorsInited = FALSE;
				}
		}
	}

#pragma code_seg()
	static BOOLEAN DhIsUserPtr(const void* p)
	{
		return (ULONG_PTR)p < 0x00007FFFFFFFFFFFULL;
	}

#pragma code_seg()
	static BOOLEAN DhCharEqCI(WCHAR a, WCHAR b)
	{
		return (WCHAR)(a | 0x20) == (WCHAR)(b | 0x20);
	}

#pragma code_seg()
	static BOOLEAN DhUniEqualsCI(PUNICODE_STRING Str, const WCHAR* Pat, SIZE_T PatLen)
	{
		if (Str == NULL || !DhIsUserPtr(Str)) return FALSE;
		__try
		{
			if (Str->Buffer == NULL || !DhIsUserPtr(Str->Buffer) || Str->Length != PatLen * sizeof(WCHAR)) return FALSE;
			for (SIZE_T i = 0; i < PatLen; ++i)
			{
				if (!DhCharEqCI(Str->Buffer[i], Pat[i])) return FALSE;
			}
			return TRUE;
		}
		__except (EXCEPTION_EXECUTE_HANDLER)
		{
			return FALSE;
		}
	}

#pragma code_seg()
	static BOOLEAN DhUniContainsCI(PUNICODE_STRING Str, const WCHAR* Pat, SIZE_T PatLen)
	{
		if (Str == NULL || !DhIsUserPtr(Str)) return FALSE;
		__try
		{
			if (Str->Buffer == NULL || !DhIsUserPtr(Str->Buffer)) return FALSE;
			SIZE_T Len = Str->Length / sizeof(WCHAR);
			if (Len < PatLen) return FALSE;

			for (SIZE_T i = 0; i + PatLen <= Len; ++i)
			{
				BOOLEAN Match = TRUE;
				for (SIZE_T j = 0; j < PatLen; ++j)
				{
					if (!DhCharEqCI(Str->Buffer[i + j], Pat[j])) { Match = FALSE; break; }
				}
				if (Match) return TRUE;
			}
			return FALSE;
		}
		__except (EXCEPTION_EXECUTE_HANDLER)
		{
			return FALSE;
		}
	}

#pragma code_seg()
	static int DhCollectDebuggerPids(HANDLE* Pids, int MaxCount)
	{
		HANDLE Bound[32];
		int BoundCount = 0;
		if (!AreDebugHideVectorsReady()) return 0;
		KIRQL OldIrql;
		KeAcquireSpinLock(&g_Lock, &OldIrql);
		for (SIZE_TYPE i = 0; i < g_Bindings->Length() && BoundCount < 32; ++i)
		{
			if ((*g_Bindings)[i].Pid != NULL && (*g_Bindings)[i].Object != NULL)
				Bound[BoundCount++] = (*g_Bindings)[i].Pid;
		}
		KeReleaseSpinLock(&g_Lock, OldIrql);

		int Count = 0;
		for (int i = 0; i < BoundCount && Count < MaxCount; ++i)
		{
			PEPROCESS Process = NULL;
			if (NT_SUCCESS(PsLookupProcessByProcessId(Bound[i], &Process)) && Process != NULL)
			{
				HANDLE Parent = GetProcessInheritedFromUniqueProcessId(Process);
				ObDereferenceObject(Process);
				if (Parent != NULL)
				{
					BOOLEAN Dup = FALSE;
					for (int j = 0; j < Count; ++j)
					{
						if (Pids[j] == Parent) { Dup = TRUE; break; }
					}
					if (!Dup) Pids[Count++] = Parent;
				}
			}
		}
		return Count;
	}

#pragma code_seg()
	static BOOLEAN DhIsPidInList(HANDLE Pid, HANDLE* Pids, int Count)
	{
		for (int i = 0; i < Count; ++i)
		{
			if (Pids[i] == Pid) return TRUE;
		}
		return FALSE;
	}

#pragma code_seg()
	static NTSTATUS NTAPI DH_NtUserBuildHwndListHandler(HANDLE hDesktop, HANDLE hwndParent, BOOLEAN bChildren, BOOLEAN bUnknown, ULONG dwThreadId, ULONG lParam, HANDLE* pWnd, PULONG pBufSize)
	{
		NTSTATUS Status = pCaller_BuildHwndList(hDesktop, hwndParent, bChildren, bUnknown, dwThreadId, lParam, pWnd, pBufSize);

		PDEBUG_OBJECT BoundObject = NULL;
		if (!(g_DH_DebugMask & 8) && NT_SUCCESS(Status) && pWnd != NULL && pBufSize != NULL && pNtUserQueryWindow != NULL && IsCurrentBound(&BoundObject))
		{
			HANDLE DbgPids[32];
			int DbgCount = DhCollectDebuggerPids(DbgPids, 32);
			if (DbgCount > 0)
			{
				__try
				{
					ULONG Count = *pBufSize;
					ULONG Out = 0;
					for (ULONG i = 0; i < Count; ++i)
					{
						HANDLE hWnd = pWnd[i];
						if (hWnd == NULL) continue;
						HANDLE OwnerPid = pNtUserQueryWindow(hWnd, 0);
						if (DhIsPidInList(OwnerPid, DbgPids, DbgCount)) continue;
						pWnd[Out++] = hWnd;
					}
					*pBufSize = Out;
				}
				__except (EXCEPTION_EXECUTE_HANDLER)
				{
				}
			}
		}
		return Status;
	}

#pragma code_seg()
	static HANDLE NTAPI DH_NtUserGetForegroundWindowHandler(void)
	{
		if (g_DH_DebugMask & 8) return pCaller_GetForegroundWindow();
		HANDLE hWnd = pCaller_GetForegroundWindow();

		PDEBUG_OBJECT BoundObject = NULL;
		if (hWnd != NULL && pNtUserQueryWindow != NULL && IsCurrentBound(&BoundObject))
		{
			HANDLE DbgPids[32];
			int DbgCount = DhCollectDebuggerPids(DbgPids, 32);
			if (DbgCount > 0)
			{
				HANDLE OwnerPid = pNtUserQueryWindow(hWnd, 0);
				if (DhIsPidInList(OwnerPid, DbgPids, DbgCount))
					return NULL;
			}
		}
		return hWnd;
	}

#pragma code_seg()
	static HANDLE NTAPI DH_NtUserFindWindowExHandler(HANDLE Parent, HANDLE ChildAfter, PUNICODE_STRING ClassName, PUNICODE_STRING WindowName, ULONG Flags)
	{
		if (KeGetCurrentIrql() <= APC_LEVEL)
		{
			static const WCHAR WinDbgClass[] = L"WinDbgFrameClass";
			static const WCHAR WinDbgName[] = L"WinDbg";

			if (DhUniEqualsCI(ClassName, WinDbgClass, 16) || DhUniContainsCI(WindowName, WinDbgName, 6))
				return NULL;
		}
		return pCaller_FindWindowEx(Parent, ChildAfter, ClassName, WindowName, Flags);
	}

#pragma code_seg()
	static VOID DhFixClassName(PUNICODE_STRING ClassInfo)
	{
		static const WCHAR WinDbgPrefix[] = L"WinDbg";
		if (ClassInfo == NULL || !DhIsUserPtr(ClassInfo)) return;
		if (KeGetCurrentIrql() > APC_LEVEL) return;

		__try
		{
			if (ClassInfo->Buffer == NULL || !DhIsUserPtr(ClassInfo->Buffer)) return;
			USHORT MaxBytes = ClassInfo->MaximumLength;
			if (MaxBytes < 6 * sizeof(WCHAR)) return;

			for (SIZE_T i = 0; i < 6; ++i)
			{
				if (!DhCharEqCI(ClassInfo->Buffer[i], WinDbgPrefix[i])) return;
			}
			ClassInfo->Buffer[0] = L'X';
		}
		__except (EXCEPTION_EXECUTE_HANDLER)
		{
		}
	}

#pragma code_seg()
	static INT NTAPI DH_NtUserGetClassNameHandler(HANDLE Wnd, int Real, PUNICODE_STRING ClassInfo)
	{
		INT Result = pCaller_GetClassName(Wnd, Real, ClassInfo);

		if (ClassInfo != NULL)
			DhFixClassName(ClassInfo);

		return Result;
	}

#pragma code_seg()
	static BOOLEAN DhModuleNameEquals(const CHAR* FileName, const WCHAR* Name)
	{
		if (FileName == NULL || Name == NULL || *Name == L'\0') return FALSE;

		while (*FileName != '\0' && *Name != L'\0')
		{
			WCHAR ModuleChar = (WCHAR)(UCHAR)*FileName;
			WCHAR TargetChar = *Name;
			if (ModuleChar >= L'a' && ModuleChar <= L'z')
				ModuleChar = (WCHAR)(ModuleChar - L'a' + L'A');
			if (TargetChar >= L'a' && TargetChar <= L'z')
				TargetChar = (WCHAR)(TargetChar - L'a' + L'A');
			if (ModuleChar != TargetChar) return FALSE;
			++FileName;
			++Name;
		}
		return *FileName == '\0' && *Name == L'\0';
	}

#pragma code_seg()
	static PUCHAR DhFindLoadedModule(const WCHAR* Name, ULONG* pSize)
	{
		if (Name == NULL || pSize == NULL) return NULL;
		*pSize = 0;

		if (!g_DhAuxKlibInited)
		{
			NTSTATUS InitStatus = AuxKlibInitialize();
			if (!NT_SUCCESS(InitStatus)) return NULL;
			g_DhAuxKlibInited = TRUE;
		}

		ULONG BufferSize = 0;
		NTSTATUS Status = AuxKlibQueryModuleInformation(&BufferSize, sizeof(AUX_MODULE_EXTENDED_INFO), NULL);
		if (!NT_SUCCESS(Status) || BufferSize == 0) return NULL;

		PAUX_MODULE_EXTENDED_INFO Modules = NULL;
		for (ULONG Attempt = 0; Attempt < 3; ++Attempt)
		{
			Modules = (PAUX_MODULE_EXTENDED_INFO)AllocNonPagedMem(BufferSize, DH_VECTOR_TAG);
			if (Modules == NULL) return NULL;

			RtlZeroMemory(Modules, BufferSize);
			Status = AuxKlibQueryModuleInformation(&BufferSize, sizeof(AUX_MODULE_EXTENDED_INFO), Modules);
			if (NT_SUCCESS(Status)) break;

			FreeNonPagedMem(Modules, DH_VECTOR_TAG);
			Modules = NULL;

			if (Status != STATUS_BUFFER_TOO_SMALL || BufferSize == 0) return NULL;
		}
		if (Modules == NULL) return NULL;

		ULONG ModuleCount = BufferSize / sizeof(AUX_MODULE_EXTENDED_INFO);
		PUCHAR FoundBase = NULL;
		ULONG FoundSize = 0;
		for (ULONG i = 0; i < ModuleCount; ++i)
		{
			const AUX_MODULE_EXTENDED_INFO& Module = Modules[i];
			if (Module.FileNameOffset < AUX_KLIB_MODULE_PATH_LEN &&
				DhModuleNameEquals((const CHAR*)(Module.FullPathName + Module.FileNameOffset), Name))
			{
				FoundBase = (PUCHAR)Module.BasicInfo.ImageBase;
				FoundSize = Module.ImageSize;
				break;
			}
		}

		FreeNonPagedMem(Modules, DH_VECTOR_TAG);
		*pSize = FoundSize;
		return FoundBase;
	}

#pragma code_seg("PAGE")
	static PVOID DhWin32Func(PKSYSTEM_SERVICE_TABLE Table, const char* Name)
	{
		UINT32 Index = HookFunctionManager::GetSyscallIndex((char*)Name);
		if (Index == (UINT32)-1) return NULL;
		Index &= 0xFFF;
		if (Table == NULL || Table->ServiceTableBase == NULL || Index >= Table->NumberOfServices) return NULL;
		if (g_DH_Win32kBase == NULL) return NULL;
		ULONG Raw = ((PULONG)Table->ServiceTableBase)[Index];
		LONG Rel = ((LONG)Raw) >> 4;
		PVOID Func = (PVOID)((PUCHAR)Table->ServiceTableBase + Rel);
		if ((PUCHAR)Func < g_DH_Win32kBase || (PUCHAR)Func >= g_DH_Win32kBase + g_DH_Win32kSize) return NULL;
		return Func;
	}

#pragma code_seg("PAGE")
	static void Win32HookOne(GlobalManager* pGlobalManager, const char* Name, PVOID Func, PVOID Handler, PVOID* pOldOut, PVOID* pCallerOut)
	{
		if (Func == NULL) return;
		if (MmGetPhysicalAddress(Func).QuadPart == 0) return;
		if (*(volatile UCHAR*)Func == EptHookCode)
		{
			KdPrint(("[LzyDebugger][Intel][Win32k] %s target=%p already contains a hook trap, skip\n", Name, Func));
			return;
		}

		PVOID Caller = pGlobalManager->functionCallerManager.GetFunctionCaller(Func);
		if (Caller == NULL)
		{
			KdPrint(("[LzyDebugger][Intel][Win32k] %s target=%p GetFunctionCaller failed\n", Name, Func));
			return;
		}
		*pOldOut = Func;
		*pCallerOut = Caller;

		EptHookRecord Record = {};
		Record.pOriginVirtAddr = Func;
		Record.pGotoVirtAddr = Handler;
		NTSTATUS HookStatus = (pGlobalManager)->eptHookManager.AddHook(Record);
		KdPrint(("[LzyDebugger][Intel][Win32k] %s target=%p caller=%p handler=%p status=0x%08X\n", Name, Func, Caller, Handler, HookStatus));
	}

#pragma code_seg("PAGE")
	void InstallWin32k(GlobalManager* pGlobalManager)
	{
		if (!g_DebugHideWin32kInstalled)
		{
			g_DebugHideWin32kInstalled = TRUE;
			if (!g_DebugHideVectorsInited)
			{
				KeInitializeSpinLock(&g_Lock);
				KeInitializeSpinLock(&g_HiddenThreadLock);

				g_Bindings = (DH_BINDING_VECTOR*)g_BindingVectorStorage;
				CallConstructor(g_Bindings);
				g_Bindings->SetCapacity(32);

				g_HiddenThreads = (DH_HIDDEN_THREAD_VECTOR*)g_HiddenThreadVectorStorage;
				CallConstructor(g_HiddenThreads);
				g_HiddenThreads->SetCapacity(64);

				g_DebugHideVectorsInited = TRUE;
			}
		}
		if (pKeServiceDescriptorTableShadow == NULL) return;

		g_DH_Win32kBase = DhFindLoadedModule(L"win32k.sys", &g_DH_Win32kSize);
		if (g_DH_Win32kBase == NULL) g_DH_Win32kBase = DhFindLoadedModule(L"win32k", &g_DH_Win32kSize);
		if (g_DH_Win32kBase == NULL) return;

		PKSYSTEM_SERVICE_TABLE Win32Table = ((PKSYSTEM_SERVICE_TABLE)pKeServiceDescriptorTableShadow) + 1;
		if (Win32Table->ServiceTableBase == NULL || Win32Table->NumberOfServices == 0) return;

		if (pNtUserQueryWindow == NULL)
			pNtUserQueryWindow = (PNtUserQueryWindow)DhWin32Func(Win32Table, "NtUserQueryWindow");

		if (pOld_FindWindowEx == NULL)
		{
			PVOID Func = DhWin32Func(Win32Table, "NtUserFindWindowEx");
			if (Func != NULL)
				Win32HookOne(pGlobalManager, "NtUserFindWindowEx", Func, (PVOID)DH_NtUserFindWindowExHandler, (PVOID*)&pOld_FindWindowEx, (PVOID*)&pCaller_FindWindowEx);
		}

		if (pOld_GetClassName == NULL)
		{
			PVOID Func = DhWin32Func(Win32Table, "NtUserGetClassName");
			if (Func != NULL)
				Win32HookOne(pGlobalManager, "NtUserGetClassName", Func, (PVOID)DH_NtUserGetClassNameHandler, (PVOID*)&pOld_GetClassName, (PVOID*)&pCaller_GetClassName);
		}

		if (pOld_BuildHwndList == NULL)
		{
			PVOID Func = DhWin32Func(Win32Table, "NtUserBuildHwndList");
			if (Func != NULL)
				Win32HookOne(pGlobalManager, "NtUserBuildHwndList", Func, (PVOID)DH_NtUserBuildHwndListHandler, (PVOID*)&pOld_BuildHwndList, (PVOID*)&pCaller_BuildHwndList);
		}

		if (pOld_GetForegroundWindow == NULL)
		{
			PVOID Func = DhWin32Func(Win32Table, "NtUserGetForegroundWindow");
			if (Func != NULL)
				Win32HookOne(pGlobalManager, "NtUserGetForegroundWindow", Func, (PVOID)DH_NtUserGetForegroundWindowHandler, (PVOID*)&pOld_GetForegroundWindow, (PVOID*)&pCaller_GetForegroundWindow);
		}
	}

#pragma code_seg("PAGE")
	void UninstallWin32k(GlobalManager* pGlobalManager)
	{
		if (pOld_FindWindowEx != NULL)
		{
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_FindWindowEx);
			pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_FindWindowEx);
			pOld_FindWindowEx = NULL; pCaller_FindWindowEx = NULL;
		}
		if (pOld_GetClassName != NULL)
		{
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_GetClassName);
			pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_GetClassName);
			pOld_GetClassName = NULL; pCaller_GetClassName = NULL;
		}
		if (pOld_BuildHwndList != NULL)
		{
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_BuildHwndList);
			pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_BuildHwndList);
			pOld_BuildHwndList = NULL; pCaller_BuildHwndList = NULL;
		}
		if (pOld_GetForegroundWindow != NULL)
		{
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_GetForegroundWindow);
			pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_GetForegroundWindow);
			pOld_GetForegroundWindow = NULL; pCaller_GetForegroundWindow = NULL;
		}
		pNtUserQueryWindow = NULL;
		if (pOld_InternalGetWindowText != NULL)
		{
			(pGlobalManager)->eptHookManager.RemoveHook(pOld_InternalGetWindowText);
			pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOld_InternalGetWindowText);
			pOld_InternalGetWindowText = NULL; pCaller_InternalGetWindowText = NULL;
		}
		if (g_DebugHideWin32kInstalled)
		{
			g_DebugHideWin32kInstalled = FALSE;
			if (!g_DebugHideMainInstalled)
				if (g_DebugHideVectorsInited)
				{
					if (g_Bindings != NULL)
					{
						CallDestroyer(g_Bindings);
						g_Bindings = NULL;
					}
					if (g_HiddenThreads != NULL)
					{
						CallDestroyer(g_HiddenThreads);
						g_HiddenThreads = NULL;
					}
					g_DebugHideVectorsInited = FALSE;
				}
		}
	}
}

