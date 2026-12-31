#ifndef HOOK_FUNCTION_H
#define HOOK_FUNCTION_H

#include "main.h"

constexpr ULONG HOOK_FUNCTION_TAG = MAKE_TAG('h', 'f', '_', ' ');

#define DH_USE_EPT 1
#include "DebugHide.h"

class HookFunctionManager
{
private:

	static NTSTATUS NTAPI NtCreateProcessHandler(
		_Out_ PHANDLE				ProcessHandle,
		_In_  ACCESS_MASK			DesiredAccess,
		_In_opt_ POBJECT_ATTRIBUTES ObjectAttributes,
		_In_  HANDLE				ParentProcess,
		_In_  BOOLEAN				InheritObjectTable,
		_In_opt_ HANDLE				SectionHandle,
		_In_opt_ HANDLE				DebugPort,
		_In_opt_ HANDLE				ExceptionPort);

	static NTSTATUS NTAPI NtCreateFileHandler(
		_Out_ PHANDLE FileHandle,
		_In_ ACCESS_MASK DesiredAccess,
		_In_ POBJECT_ATTRIBUTES ObjectAttributes,
		_Out_ PIO_STATUS_BLOCK IoStatusBlock,
		_In_opt_ PLARGE_INTEGER AllocationSize,
		_In_ ULONG FileAttributes,
		_In_ ULONG ShareAccess,
		_In_ ULONG CreateDisposition,
		_In_ ULONG CreateOptions,
		_In_reads_bytes_opt_(EaLength) PVOID EaBuffer,
		_In_ ULONG EaLength);

	static NTSTATUS NTAPI NtQuerySystemInformationHandler(
		SYSTEM_INFORMATION_CLASS SystemInformationClass,
		PVOID                    SystemInformation,
		ULONG                    SystemInformationLength,
		PULONG                   ReturnLength);

	static NTSTATUS NTAPI NtSystemDebugControlHandler(
		__in SYSDBG_COMMAND Command,          // 要执行的操作
		__in_opt PVOID InputBuffer,           // 输入参数（结构体，视命令而定）
		__in ULONG InputBufferLength,
		__out_opt PVOID OutputBuffer,
		__in ULONG OutputBufferLength,
		__out_opt PULONG ReturnLength);


#pragma data_seg()
	inline static bool isInited = false;
	inline static PNtCreateProcess pOldNtCreateProcess = NULL;
	inline static PNtCreateProcess pNtCreateProcessCaller = NULL;

	inline static PNtCreateFile pOldNtCreateFile = NULL;
	inline static PNtCreateFile pNtCreateFileCaller = NULL;

	inline static PNtQuerySystemInformation pOldNtQuerySystemInformation = NULL;
	inline static PNtQuerySystemInformation pNtQuerySystemInformationCaller = NULL;

	inline static PNtSystemDebugControl pOldNtSystemDebugControl = NULL;
	inline static PNtSystemDebugControl pNtSystemDebugControlCaller = NULL;


	inline static unsigned char buffer[sizeof(KernelVector<SyscallIndexIn, HOOK_FUNCTION_TAG, NonPaged>)];
#pragma data_seg()
public:

#pragma code_seg("PAGE")
	static NTSTATUS Init()
	{
		if (!isInited)
		{
			CallConstructor((KernelVector<SyscallIndexIn, HOOK_FUNCTION_TAG, NonPaged>*)buffer);
			isInited = true;
		}
		return STATUS_SUCCESS;
	}
#pragma code_seg("PAGE")
	static void Deinit()
	{
		if (isInited)
		{
			CallDestroyer((KernelVector<SyscallIndexIn, HOOK_FUNCTION_TAG, NonPaged>*)buffer);
			isInited = false;
		}
	}
	static void SetSyscallIndex(char* pFunctionName, UINT32 index);
	static UINT32 GetSyscallIndex(char* pFunctionName);
#pragma code_seg("PAGE")
	static void HookSSDT(PVOID pSSDT, GlobalManager* pGlobalManager)
	{
		KdPrint(("[LzyDebugger][Intel][SSDT] HookSSDT enter\n"));
		EptHookRecord record = {};

		UINT32 index = GetSyscallIndex("NtCreateProcess");

		pOldNtCreateProcess = (PNtCreateProcess)GetSubFunctionInSSDTByIndex(pSSDT, index);
		pNtCreateProcessCaller = (PNtCreateProcess)pGlobalManager->functionCallerManager.GetFunctionCaller(pOldNtCreateProcess);

		record.pOriginVirtAddr = pOldNtCreateProcess;
		record.pGotoVirtAddr = NtCreateProcessHandler;

		NTSTATUS HookStatusNtCreateProcess = pGlobalManager->eptHookManager.AddHook(record);
		KdPrint(("[LzyDebugger][Intel][SSDT] NtCreateProcess target=%p caller=%p status=0x%08X\n", pOldNtCreateProcess, pNtCreateProcessCaller, HookStatusNtCreateProcess));

		index = GetSyscallIndex("NtCreateFile");

		pOldNtCreateFile = (PNtCreateFile)GetSubFunctionInSSDTByIndex(pSSDT, index);
		pNtCreateFileCaller = (PNtCreateFile)pGlobalManager->functionCallerManager.GetFunctionCaller(pOldNtCreateFile);

		record.pOriginVirtAddr = pOldNtCreateFile;
		record.pGotoVirtAddr = NtCreateFileHandler;

		NTSTATUS HookStatusNtCreateFile = pGlobalManager->eptHookManager.AddHook(record);
		KdPrint(("[LzyDebugger][Intel][SSDT] NtCreateFile target=%p caller=%p status=0x%08X\n", pOldNtCreateFile, pNtCreateFileCaller, HookStatusNtCreateFile));

		// IOCTL 派发时当前就是用户进程上下文
		PHYSICAL_ADDRESS pa = MmGetPhysicalAddress((PVOID)0x7FFE0000);
		if (!pa.QuadPart) return;

		PKUSER_SHARED_DATA pUserData = (PKUSER_SHARED_DATA)MmMapIoSpace(pa, PAGE_SIZE, MmNonCached);
		if (pUserData == NULL) return;

		pUserData->KdDebuggerEnabled = FALSE;

		MmUnmapIoSpace(pUserData, PAGE_SIZE);

		index = GetSyscallIndex("NtQuerySystemInformation");

		pOldNtQuerySystemInformation = (PNtQuerySystemInformation)GetSubFunctionInSSDTByIndex(pSSDT, index);
		pNtQuerySystemInformationCaller = (PNtQuerySystemInformation)pGlobalManager->functionCallerManager.GetFunctionCaller(pOldNtQuerySystemInformation);

		record.pOriginVirtAddr = pOldNtQuerySystemInformation;
		record.pGotoVirtAddr = NtQuerySystemInformationHandler;

		NTSTATUS HookStatusNtQuerySystemInformation = pGlobalManager->eptHookManager.AddHook(record);
		KdPrint(("[LzyDebugger][Intel][SSDT] NtQuerySystemInformation target=%p caller=%p status=0x%08X\n", pOldNtQuerySystemInformation, pNtQuerySystemInformationCaller, HookStatusNtQuerySystemInformation));

		index = GetSyscallIndex("NtSystemDebugControl");

		pOldNtSystemDebugControl = (PNtSystemDebugControl)GetSubFunctionInSSDTByIndex(pSSDT, index);
		pNtSystemDebugControlCaller = (PNtSystemDebugControl)pGlobalManager->functionCallerManager.GetFunctionCaller(pOldNtSystemDebugControl);

		record.pOriginVirtAddr = pOldNtSystemDebugControl;
		record.pGotoVirtAddr = NtSystemDebugControlHandler;

		NTSTATUS HookStatusNtSystemDebugControl = pGlobalManager->eptHookManager.AddHook(record);
		KdPrint(("[LzyDebugger][Intel][SSDT] NtSystemDebugControl target=%p caller=%p status=0x%08X\n", pOldNtSystemDebugControl, pNtSystemDebugControlCaller, HookStatusNtSystemDebugControl));

	}
#pragma code_seg("PAGE")
	static void UnhookSSDT(GlobalManager* pGlobalManager)
	{
		if (pOldNtCreateProcess != NULL)
		{
			pGlobalManager->eptHookManager.RemoveHook(pOldNtCreateProcess);
			pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOldNtCreateProcess);
			pOldNtCreateProcess = NULL;
			pNtCreateProcessCaller = NULL;
		}

		if (pOldNtCreateFile != NULL)
		{
			pGlobalManager->eptHookManager.RemoveHook(pOldNtCreateFile);
			pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOldNtCreateFile);
			pOldNtCreateFile = NULL;
			pNtCreateFileCaller = NULL;
		}

		if (pOldNtQuerySystemInformation != NULL)
		{
			pGlobalManager->eptHookManager.RemoveHook(pOldNtQuerySystemInformation);
			pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOldNtQuerySystemInformation);
			pOldNtQuerySystemInformation = NULL;
			pNtQuerySystemInformationCaller = NULL;
		}

		if (pOldNtSystemDebugControl != NULL)
		{
			pGlobalManager->eptHookManager.RemoveHook(pOldNtSystemDebugControl);
			pGlobalManager->functionCallerManager.RemoveFunctionCaller(pOldNtSystemDebugControl);
			pOldNtSystemDebugControl = NULL;
			pNtSystemDebugControlCaller = NULL;
		}
	}
};

#endif
