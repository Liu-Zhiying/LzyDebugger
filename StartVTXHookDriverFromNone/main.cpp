#include "main.h"
#include "HookFunction.h"
#include "VirtualMemoryHelper.h"
#include "ProcessThreadHelper.h"

#pragma data_seg()
VOID* pNtosKrnlBase = NULL;
VOID* pKeServiceDescriptorTable = NULL;
PMmCopyVirtualMemory pMmCopyVirtualMemory = NULL;
PTR_TYPE DirectoryTableBaseRVA;
GlobalManager* pGlobalManager = NULL;
PPsSuspendProcess pPsSuspendProcess = NULL;
PPsResumeProcess pPsResumeProcess = NULL;
PVOID ntdll_DbgBreakPoint = NULL;
PVOID g_DH_SetProcessDebugObject = NULL;
PVOID g_DH_CopyProcessDebugPort = NULL;
PVOID g_DH_ClearProcessDebugObject = NULL;
PVOID g_DH_CreateThread = NULL;
PVOID g_DH_ExitThread = NULL;
PVOID g_DH_ExitProcess = NULL;
PVOID g_DH_MapViewOfSection = NULL;
PVOID g_DH_UnMapViewOfSection = NULL;
PVOID g_DH_ForwardException = NULL;
PVOID g_DH_NtDebugActiveProcess = NULL;
PVOID g_DH_NtQueryInformationProcess = NULL;
PVOID g_DH_NtQueryInformationThread = NULL;
PVOID g_DH_NtSetInformationThread = NULL;
PVOID g_DH_NtQueryObject = NULL;
PVOID g_DH_NtTerminateProcess = NULL;
PVOID g_DH_NtClose = NULL;
ULONG_PTR g_DH_ProcessDebugPortOffset = 0;
ULONG_PTR g_DH_HeapFlagsOffset = 0;
ULONG_PTR g_DH_HeapForceFlagsOffset = 0;
ULONG_PTR g_DH_ProcessPebOffset = 0;
ULONG_PTR g_DH_ProcessInheritedFromUniqueProcessIdOffset = 0;
ULONG_PTR g_DH_ThreadProcessOffset = 0;
PVOID pKeServiceDescriptorTableShadow = NULL;
#pragma data_seg()

#pragma code_seg("PAGE")
NTSTATUS DriverIOHandler(IN PDEVICE_OBJECT,
	IN PIRP Irp)
{
	PAGED_CODE();
	Irp->IoStatus.Status = STATUS_SUCCESS;
	Irp->IoStatus.Information = 0;
	IoCompleteRequest(Irp, IO_NO_INCREMENT);
	return STATUS_SUCCESS;
}

#pragma code_seg("PAGE")
extern "C" PVOID PsGetProcessSectionBaseAddress(PEPROCESS Process);
NTSTATUS DriverControlHandler(IN PDEVICE_OBJECT,
	IN PIRP Irp)
{
	PAGED_CODE();

	PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
	NTSTATUS           Status = STATUS_SUCCESS;
	ULONG_PTR          Info = 0;

	switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
	{

	case IOCTL_SET_KERNEL_RVA:
	{
		ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;   // 输入
		//ULONG outLen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;  // 输出

		//设置SSDT的地址

		if (inLen == sizeof(KernelRvaInfo))
		{
			KernelRvaInfo* pInfo = (KernelRvaInfo*)Irp->AssociatedIrp.SystemBuffer;

			VOID* pZwCreateFile = ZwCreateFile;

			pNtosKrnlBase = (VOID*)((PCHAR)pZwCreateFile - (ULONG_PTR)pInfo->ZwCreateFileRVA);
			pKeServiceDescriptorTable = (PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->KeServiceDescriptorTableRVA;
			DirectoryTableBaseRVA = (PTR_TYPE)pInfo->DirectoryTableBaseRVA;
			pMmCopyVirtualMemory = (PMmCopyVirtualMemory)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->MmCopyVirtualMemoryRVA);
			pPsSuspendProcess = (PPsSuspendProcess)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->PsSuspendProcessRVA);
			pPsResumeProcess = (PPsResumeProcess)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->PsResumeProcessRVA);
			ntdll_DbgBreakPoint = pInfo->ntdll_DbgBreakPoint;
			g_DH_SetProcessDebugObject = (VOID*)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->DbgkpSetProcessDebugObjectRVA);
			g_DH_CopyProcessDebugPort = (VOID*)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->DbgkCopyProcessDebugPortRVA);
			g_DH_ClearProcessDebugObject = (VOID*)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->DbgkClearProcessDebugObjectRVA);
			g_DH_CreateThread = (VOID*)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->DbgkCreateThreadRVA);
			g_DH_ExitThread = (VOID*)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->DbgkExitThreadRVA);
			g_DH_ExitProcess = (VOID*)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->DbgkExitProcessRVA);
			g_DH_MapViewOfSection = (VOID*)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->DbgkMapViewOfSectionRVA);
			g_DH_UnMapViewOfSection = (VOID*)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->DbgkUnMapViewOfSectionRVA);
			g_DH_ForwardException = (VOID*)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->DbgkForwardExceptionRVA);
			g_DH_NtDebugActiveProcess = (VOID*)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->NtDebugActiveProcessRVA);
			g_DH_NtQueryInformationProcess = (VOID*)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->NtQueryInformationProcessRVA);
			g_DH_NtQueryInformationThread = (VOID*)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->NtQueryInformationThreadRVA);
			g_DH_NtSetInformationThread = (VOID*)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->NtSetInformationThreadRVA);
			g_DH_NtQueryObject = (VOID*)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->NtQueryObjectRVA);
			g_DH_NtTerminateProcess = (VOID*)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->NtTerminateProcessRVA);
			g_DH_ProcessDebugPortOffset = (ULONG_PTR)pInfo->ProcessDebugPortOffset;
			g_DH_HeapFlagsOffset = (ULONG_PTR)pInfo->HeapFlagsOffset;
			g_DH_HeapForceFlagsOffset = (ULONG_PTR)pInfo->HeapForceFlagsOffset;
			g_DH_ProcessPebOffset = (ULONG_PTR)pInfo->ProcessPebOffset;
			g_DH_ProcessInheritedFromUniqueProcessIdOffset = (ULONG_PTR)pInfo->ProcessInheritedFromUniqueProcessIdOffset;
			g_DH_ThreadProcessOffset = (ULONG_PTR)pInfo->ThreadProcessOffset;
			pKeServiceDescriptorTableShadow = (VOID*)((PCHAR)pNtosKrnlBase + (ULONG_PTR)pInfo->KeServiceDescriptorTableShadowRVA);

			Info = sizeof(KernelRvaInfo);
		}
		break;
	}
	case IOCTL_START_VM_AND_HOOK:
	{
		//启用进程HOOK
		pGlobalManager->eptHookManager.EnableProcessHook(DirectoryTableBaseRVA);

		//开始进行虚拟化
		pGlobalManager->vtxManager.EnterVirtualization();

		KdPrint(("[LzyDebugger][Intel] IOCTL_START: installing hooks\n"));
		HookFunctionManager::HookSSDT(pKeServiceDescriptorTable, pGlobalManager);
		DebugHide::Install(pGlobalManager);
		DebugHide::InstallWin32k(pGlobalManager);
		KdPrint(("[LzyDebugger][Intel] IOCTL_START: hook installation complete\n"));

		Info = 0;                                              // 纯写入，无返回长度
		break;
	}

	case IOCTL_STOP_VM_AND_UNHOOK:
	{
		KdPrint(("[LzyDebugger][Intel] IOCTL_STOP: unhooking\n"));
		//禁用进程HOOK
		pGlobalManager->eptHookManager.DisableProcessHook();

		HookFunctionManager::UnhookSSDT(pGlobalManager);
		DebugHide::Uninstall(pGlobalManager);
		DebugHide::UninstallWin32k(pGlobalManager);

		//开始退出虚拟化
		pGlobalManager->vtxManager.LeaveVirtualization();
		KdPrint(("[LzyDebugger][Intel] IOCTL_STOP: complete\n"));

		Info = 0;
		break;
	}
	case IOCTL_SET_DEBUG_MASK:
	{
		ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
		if (inLen >= sizeof(ULONG))
		{
			g_DH_DebugMask = *(ULONG*)Irp->AssociatedIrp.SystemBuffer;
			Status = STATUS_SUCCESS;
			Info = sizeof(ULONG);
		}
		break;
	}
	case IOCTL_SET_SYSCALL_INDEX:
	{
		ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;   // 输入

		if (inLen == sizeof(SyscallIndexIn))
		{
			SyscallIndexIn* pInfo = (SyscallIndexIn*)Irp->AssociatedIrp.SystemBuffer;

			HookFunctionManager::SetSyscallIndex(pInfo->functionName, pInfo->index);

			Info = inLen;
		}
		break;
	}
	case IOCTL_ADD_HOOK:
	{
		ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;   // 输入
		//ULONG outLen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;  // 输出

		if (inLen == sizeof(EptProcessHookRecordIn))
		{
			EptProcessHookRecordIn* pInfo = (EptProcessHookRecordIn*)Irp->AssociatedIrp.SystemBuffer;

			EptProcessHookRecord record = {};

			record.pOriginVirtAddr = pInfo->pOriginVirtAddr;
			record.pGotoVirtAddr = pInfo->pGotoVirtAddr;

			PEPROCESS pProcess = NULL;

			{
				PsLookupProcessByProcessId((HANDLE)pInfo->processId, &pProcess);

				if (pProcess == NULL)
				{
					Status = STATUS_UNSUCCESSFUL;
					break;
				}

				//触发写时复制

				Status = TouchReadonlyCowPage(record.pOriginVirtAddr, pProcess);

				if (!NT_SUCCESS(Status))
					break;

				//锁定页面

				Status = LockVirtualMemory(pInfo->pOriginVirtAddr, pProcess);

				if (!NT_SUCCESS(Status))
					break;

				Status = LockVirtualMemory(pInfo->pGotoVirtAddr, pProcess);

				if (!NT_SUCCESS(Status))
					break;

				pGlobalManager->eptHookManager.AddProcessHook(record, pProcess);

			} while (false);

			if (pProcess != NULL)
				ObDereferenceObject(pProcess);

			Info = inLen;
		}
		break;
	}
	case IOCTL_REMOVE_HOOK:
	{
		ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;   // 输入
		//ULONG outLen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;  // 输出

		if (inLen == sizeof(EptProcessHookRecordIn))
		{
			EptProcessHookRecordIn* pInfo = (EptProcessHookRecordIn*)Irp->AssociatedIrp.SystemBuffer;

			PEPROCESS pProcess = NULL;

			PsLookupProcessByProcessId((HANDLE)pInfo->processId, &pProcess);

			if (pProcess == NULL)
			{
				Status = STATUS_UNSUCCESSFUL;
				break;
			}

			UnlockVirtualMemory(pInfo->pOriginVirtAddr, pProcess);

			UnlockVirtualMemory(pInfo->pGotoVirtAddr, pProcess);

			pGlobalManager->eptHookManager.RemoveProcessHook(pInfo->pOriginVirtAddr, pGlobalManager->eptHookManager.GetProcessCr3(pProcess));

			ObDereferenceObject(pProcess);

			Info = inLen;
		}
		break;
	}
	case IOCTL_GET_PHYSICAL_ADDRESS:
	{
		ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;   // 输入
		ULONG outLen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;  // 输出

		if (inLen == sizeof(PVOID) && outLen == sizeof(PVOID))
		{
			PVOID* pInfo = (PVOID*)Irp->AssociatedIrp.SystemBuffer;

			*pInfo = (PVOID)MmGetPhysicalAddress(*pInfo).QuadPart;

			Info = inLen;
		}
		break;
	}
	case IOCTL_READ_PROCESS_MEMORY:
	{
		Status = STATUS_UNSUCCESSFUL;

		LONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
		ULONG outLen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;

		if (inLen == sizeof(RwProcessMemoryIn) && outLen == sizeof(RwProcessMemoryIn))
		{
			RwProcessMemoryIn* pInfo = (RwProcessMemoryIn*)Irp->AssociatedIrp.SystemBuffer;

			PEPROCESS pProcess1 = NULL, pProcess2 = NULL;
			PMDL pMdl2 = NULL;
			PVOID pSysAddr2 = NULL;
			BOOLEAN bMdl2Locked = FALSE;
			KAPC_STATE apcState;
			BOOLEAN bAttached = FALSE;

			pInfo->nSizeRW = 0;

			do
			{
				if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)pInfo->processId1, &pProcess1)))
					break;
				if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)pInfo->processId2, &pProcess2)))
					break;

				/* ---- 锁定进程2的目标缓冲区 ---- */
				KeStackAttachProcess((PRKPROCESS)pProcess2, &apcState);
				bAttached = TRUE;

				pMdl2 = IoAllocateMdl(pInfo->pBaseAddress, (ULONG)pInfo->nSize, FALSE, FALSE, NULL);
				if (pMdl2 == NULL) break;

				__try {
					ProbeForRead(pInfo->pBaseAddress, pInfo->nSize, 1);
					MmProbeAndLockPages(pMdl2, UserMode, IoReadAccess);
					bMdl2Locked = TRUE;
				}
				__except (EXCEPTION_EXECUTE_HANDLER) {
					break;
				}

				pSysAddr2 = MmGetSystemAddressForMdlSafe(pMdl2, NormalPagePriority);
				if (pSysAddr2 == NULL) break;

				KeUnstackDetachProcess(&apcState);
				bAttached = FALSE;

				/* ---- 锁定进程1的源缓冲区 ---- */
				KeStackAttachProcess((PRKPROCESS)pProcess1, &apcState);
				bAttached = TRUE;

				__try {
					ProbeForWrite(pInfo->pBuffer, pInfo->nSize, 1);
					RtlCopyMemory(pInfo->pBuffer, pSysAddr2, pInfo->nSize);
					pInfo->nSizeRW = pInfo->nSize;
					Status = STATUS_SUCCESS;
				}
				__except (EXCEPTION_EXECUTE_HANDLER) {
					break;
				}

				KeUnstackDetachProcess(&apcState);
				bAttached = FALSE;

			} while (false);

			/* ---- 清理 ---- */
			if (bAttached)
				KeUnstackDetachProcess(&apcState);

			if (pMdl2 != NULL && bMdl2Locked)
			{
				KeStackAttachProcess((PRKPROCESS)pProcess2, &apcState);
				MmUnlockPages(pMdl2);
				KeUnstackDetachProcess(&apcState);
			}

			if (pMdl2 != NULL) IoFreeMdl(pMdl2);

			if (pProcess2 != NULL) ObDereferenceObject(pProcess2);
			if (pProcess1 != NULL) ObDereferenceObject(pProcess1);

			Info = inLen;
		}
		break;
	}
	case IOCTL_WRITE_PROCESS_MEMORY:
	{
		Status = STATUS_UNSUCCESSFUL;

		LONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
		ULONG outLen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;

		if (inLen == sizeof(RwProcessMemoryIn) && outLen == sizeof(RwProcessMemoryIn))
		{
			RwProcessMemoryIn* pInfo = (RwProcessMemoryIn*)Irp->AssociatedIrp.SystemBuffer;

			PEPROCESS pProcess1 = NULL, pProcess2 = NULL;
			PMDL pMdl1 = NULL;
			PVOID pSysAddr1 = NULL;
			BOOLEAN bMdl1Locked = FALSE;
			KAPC_STATE apcState;
			BOOLEAN bAttached = FALSE;

			pInfo->nSizeRW = 0;

			do
			{
				if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)pInfo->processId1, &pProcess1)))
					break;
				if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)pInfo->processId2, &pProcess2)))
					break;

				/* ---- 锁定进程1的目标缓冲区（将被写入） ---- */
				KeStackAttachProcess((PRKPROCESS)pProcess1, &apcState);
				bAttached = TRUE;

				pMdl1 = IoAllocateMdl(pInfo->pBuffer, (ULONG)pInfo->nSize, FALSE, FALSE, NULL);
				if (pMdl1 == NULL) break;

				__try {
					MmProbeAndLockPages(pMdl1, UserMode, IoReadAccess);
					bMdl1Locked = TRUE;
				}
				__except (EXCEPTION_EXECUTE_HANDLER) {
					break;
				}

				pSysAddr1 = MmGetSystemAddressForMdlSafe(pMdl1, NormalPagePriority);
				if (pSysAddr1 == NULL) break;

				KeUnstackDetachProcess(&apcState);
				bAttached = FALSE;

				/* ---- 锁定进程2的源缓冲区（读取来源） ---- */
				KeStackAttachProcess((PRKPROCESS)pProcess2, &apcState);
				bAttached = TRUE;

				__try {
					ProbeForWrite(pInfo->pBaseAddress, pInfo->nSize, 1);
					RtlCopyMemory(pInfo->pBaseAddress, pSysAddr1, pInfo->nSize);
					pInfo->nSizeRW = pInfo->nSize;
					Status = STATUS_SUCCESS;
				}
				__except (EXCEPTION_EXECUTE_HANDLER) {
					break;
				}

				KeUnstackDetachProcess(&apcState);
				bAttached = FALSE;

			} while (false);

			/* ---- 清理 ---- */
			if (bAttached)
				KeUnstackDetachProcess(&apcState);

			if (pMdl1 != NULL && bMdl1Locked)
			{
				KeStackAttachProcess((PRKPROCESS)pProcess1, &apcState);
				MmUnlockPages(pMdl1);
				KeUnstackDetachProcess(&apcState);
			}

			if (pMdl1 != NULL) IoFreeMdl(pMdl1);

			if (pProcess2 != NULL) ObDereferenceObject(pProcess2);
			if (pProcess1 != NULL) ObDereferenceObject(pProcess1);

			Info = inLen;
		}
		break;
	}
	case IOCTL_READ_PROCESS_MEMORY_2:
	{
		Status = STATUS_UNSUCCESSFUL;

		LONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
		ULONG outLen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;

		if (inLen == sizeof(RwProcessMemoryIn) && outLen == sizeof(RwProcessMemoryIn))
		{
			RwProcessMemoryIn* pInfo = (RwProcessMemoryIn*)Irp->AssociatedIrp.SystemBuffer;
			PEPROCESS pProcess1 = NULL, pProcess2 = NULL;

			pInfo->nSizeRW = 0;

			do
			{
				if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)pInfo->processId1, &pProcess1)))
					break;
				if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)pInfo->processId2, &pProcess2)))
					break;

				Status = pMmCopyVirtualMemory(pProcess2, pInfo->pBaseAddress, pProcess1, pInfo->pBuffer, pInfo->nSize, ExGetPreviousMode(), &pInfo->nSizeRW);

			} while (false);

			Info = inLen;
		}
		break;
	}
	case IOCTL_WRITE_PROCESS_MEMORY_2:
	{
		Status = STATUS_UNSUCCESSFUL;

		LONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
		ULONG outLen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;

		if (inLen == sizeof(RwProcessMemoryIn) && outLen == sizeof(RwProcessMemoryIn))
		{
			RwProcessMemoryIn* pInfo = (RwProcessMemoryIn*)Irp->AssociatedIrp.SystemBuffer;
			PEPROCESS pProcess1 = NULL, pProcess2 = NULL;

			pInfo->nSizeRW = 0;

			do
			{
				if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)pInfo->processId1, &pProcess1)))
					break;
				if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)pInfo->processId2, &pProcess2)))
					break;

				Status = pMmCopyVirtualMemory(pProcess1, pInfo->pBuffer, pProcess2, pInfo->pBaseAddress, pInfo->nSize, ExGetPreviousMode(), &pInfo->nSizeRW);

			} while (false);

			Info = inLen;
		}
		break;
	}

	case IOCTL_DEBUG_BREAK_PROCESS:
	{
		Status = STATUS_UNSUCCESSFUL;

		LONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;

		if (inLen == sizeof(UINT64))
		{
			UINT64* pProcessId = (UINT64*)Irp->AssociatedIrp.SystemBuffer;
			PEPROCESS pProcess = NULL;
			HANDLE hUserThread = NULL;
			HANDLE userThreadId = NULL;

			do
			{
				if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)*pProcessId, &pProcess)))
					break;

				Status = CreateUserThread(pProcess, (PUSER_THREAD_START_ROUTINE)ntdll_DbgBreakPoint, NULL, &hUserThread, &userThreadId);

				if (!NT_SUCCESS(Status))
					break;

				Status = STATUS_SUCCESS;

			} while (false);

			if (hUserThread != NULL)
				ZwClose(hUserThread);

			if (pProcess != NULL)
				ObDereferenceObject(pProcess);

			Info = inLen;
		}

		break;
	}
	default:
	{
		Status = STATUS_INVALID_DEVICE_REQUEST;                    // 4. 不识别的 IOCTL
		break;
	}
	}

	Irp->IoStatus.Status = Status;                            // 5. 回填结果
	Irp->IoStatus.Information = Info;

	IoCompleteRequest(Irp, IO_NO_INCREMENT);

	return Status;
}

#pragma code_seg("PAGE")
void UnloadDriver(IN PDRIVER_OBJECT drvObj)
{
	PAGED_CODE();
	PDEVICE_OBJECT devObj = drvObj->DeviceObject;
	if (devObj != NULL)
	{
		if (pGlobalManager != NULL)
		{
			pGlobalManager->eptHookManager.DisableProcessHook();
			HookFunctionManager::UnhookSSDT(pGlobalManager);
			DebugHide::Uninstall(pGlobalManager);
			DebugHide::UninstallWin32k(pGlobalManager);
			pGlobalManager->vtxManager.LeaveVirtualization();
		}
		CallDestroyer(pGlobalManager);

		HookFunctionManager::Deinit();

		UNICODE_STRING symLinkName;
		RtlInitUnicodeString(&symLinkName, L"\\DosDevices\\VTXDriver");
		//如果你在DriverEntry里面调用IoCreateSymbolicLink的话加上这句
		//因为你在DriverEntry里面使用的常量跟着DriverEntry一起卸载了
		IoDeleteSymbolicLink(&symLinkName);
		IoDeleteDevice(devObj);
	}
	KdPrint(("VT-X driver has exited\n"));
}

#pragma code_seg("INIT")
extern "C" NTSTATUS DriverEntry(IN PDRIVER_OBJECT pDriverObject,
	IN PUNICODE_STRING)
{
	//过ObRegisterCallbacks驱动签名检测
	PVOID thisDrvSection = pDriverObject->DriverSection;
	*((PUINT32)((PUCHAR)thisDrvSection + 0x68)) |= 0x20;

	pDriverObject->MajorFunction[IRP_MJ_CLOSE] =
		pDriverObject->MajorFunction[IRP_MJ_CREATE] =
		pDriverObject->MajorFunction[IRP_MJ_READ] =
		pDriverObject->MajorFunction[IRP_MJ_WRITE] = DriverIOHandler;
		
	pDriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DriverControlHandler;
	pDriverObject->DriverUnload = UnloadDriver;

	UINT32 initStep = 0;
	NTSTATUS status = STATUS_SUCCESS;
	PDEVICE_OBJECT fdo = NULL;
	UNICODE_STRING devName;
	UNICODE_STRING symLinkName;
	RtlInitUnicodeString(&devName, L"\\Device\\VTXDriver");
	RtlInitUnicodeString(&symLinkName, L"\\DosDevices\\VTXDriver");

	do
	{
		KdPrint(("DriverEntry(): Starting VT-X Driver\n"));

		status = IoCreateDevice(pDriverObject, sizeof(GlobalManager), &devName, FILE_DEVICE_UNKNOWN,
			0, FALSE, &fdo);
		if (!NT_SUCCESS(status))
			break;
		initStep = 1;

		status = IoCreateSymbolicLink(&symLinkName, &devName);
		if (!NT_SUCCESS(status))
			break;
		initStep = 2;

		//使用设备扩展初始化GlobalManager
		pGlobalManager = ((GlobalManager*)fdo->DeviceExtension);
		CallConstructor(pGlobalManager);

		HookFunctionManager::Init();

		//进入VM
		status = pGlobalManager->Init();
		if (!NT_SUCCESS(status))
			break;

		//暂时退出VM
		pGlobalManager->vtxManager.LeaveVirtualization();

		initStep = 3;

		fdo->Flags |= DO_BUFFERED_IO;
		KdPrint(("DriverEntry(): VT-X Driver Start successfully.\n"));
	} while (0);

	if (!NT_SUCCESS(status))
	{
		CHAR errorInfo[100] = {};
		sprintf(errorInfo, "DriverEntry(): VT-X Driver Init Err, Step: %d, Code: %x\n", initStep, status);
		KdPrint((errorInfo));
		switch (initStep)
		{
		case 3:
			CallDestroyer(pGlobalManager);
		case 2:
			IoDeleteSymbolicLink(&symLinkName);
		case 1:
			IoDeleteDevice(fdo);
		default:
			break;
		}
	}

	return status;
}
