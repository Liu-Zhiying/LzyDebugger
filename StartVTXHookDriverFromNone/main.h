#ifndef MAIN_H
#define MAIN_H

#define DRIVER_USE

#include "VTX.h"
#include "Hook.h"
#include "PageTable.h"
#include "Basic.h"
#include "SSDT.h"
#include "ntapi.h"
#include "../LzyDebuggerDll/CtrlDefine.h"
#include <stdio.h>
#include <intrin.h>

constexpr ULONG MAIN_TAG = MAKE_TAG('m', 'a', 'i', ' ');

//二选一取消注释，测试驱动的两个功能
#define TEST_EPT_HOOK
//#define TEST_MSR_HOOK

//是否测试NPT HOOK删除
//#define TEST_NPT_HOOK_REMOVE

class GlobalManager : public IManager
{
public:
	VTXManager vtxManager;
#if defined(TEST_EPT_HOOK)
	EptHookManager eptHookManager;
	FunctionCallerManager functionCallerManager;
#else
	MsrHookManager<1> msrHookManager;
#endif

#if defined(TEST_EPT_HOOK)
	void HookApi();
#else
	void SetMsrHookParameters();
	void EnableMsrHook();
#endif
	
	virtual NTSTATUS Init() override;
	virtual void Deinit() override;
	virtual ~GlobalManager();
};

extern VOID* pKeServiceDescriptorTable;
extern ULONG_PTR g_DH_ProcessPebOffset;
extern ULONG_PTR g_DH_ProcessInheritedFromUniqueProcessIdOffset;
extern ULONG_PTR g_DH_ThreadProcessOffset;
extern PVOID g_DH_SetProcessDebugObject;
extern PVOID g_DH_CopyProcessDebugPort;
extern PVOID g_DH_ClearProcessDebugObject;
extern PVOID g_DH_CreateThread;
extern PVOID g_DH_ExitThread;
extern PVOID g_DH_ExitProcess;
extern PVOID g_DH_MapViewOfSection;
extern PVOID g_DH_UnMapViewOfSection;
extern PVOID g_DH_ForwardException;
extern PVOID g_DH_NtDebugActiveProcess;
extern PVOID g_DH_NtQueryInformationProcess;
extern PVOID g_DH_NtQueryInformationThread;
extern PVOID g_DH_NtSetInformationThread;
extern PVOID g_DH_NtQueryObject;
extern PVOID g_DH_NtTerminateProcess;
extern PVOID g_DH_NtClose;
extern ULONG_PTR g_DH_ProcessDebugPortOffset;
extern ULONG_PTR g_DH_HeapFlagsOffset;
extern ULONG_PTR g_DH_HeapForceFlagsOffset;
extern PVOID ntdll_DbgBreakPoint;
extern PPsSuspendProcess pPsSuspendProcess;
extern PPsResumeProcess pPsResumeProcess;
extern PVOID pKeServiceDescriptorTableShadow;
extern PVOID pKeServiceDescriptorTable;

#endif
