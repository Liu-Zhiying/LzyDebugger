#include "init.h"
#include "utils.h"
#include "pdb_validator.h"
#include "pdb_search.h"
#include "syscall_reader.h"
#include "Cpu.h"
#include "CtrlDefine.h"
#include "driver_utils.h"
#include <string>
#include <locale>
#include <codecvt>
#include <stdlib.h>
#include <io.h>
#include <fcntl.h>

constexpr LPCWSTR pServiceNameIntel = L"VTXDriver";
constexpr LPCSTR pDriverNameIntel = "StartVTXHookDriverFromNone.sys";
constexpr LPCWSTR pDriverDeviceNameIntel = L"\\\\.\\VTXDriver";

constexpr LPCWSTR pServiceNameAMD = L"AMDVDriver";
constexpr LPCSTR pDriverNameAMD = "AMDVTDriver.sys";
constexpr LPCWSTR pDriverDeviceNameAMD = L"\\\\.\\AMDVTDriver";

HANDLE hDevice = INVALID_HANDLE_VALUE;

// GBK -> UTF-16 (std::wstring)
std::wstring gbk_to_utf16(const std::string& gbk)
{
	// 1. 构造一个“多字节→宽字符”的 codecvt，用系统 GBK 环境
	//    Windows: "Chinese_China.936" 或 "zh-CN"
	//    Linux:   "zh_CN.gb18030" （glibc 支持）
	std::wstring_convert<
		std::codecvt_byname<wchar_t, char, std::mbstate_t>> conv(
			new std::codecvt_byname<wchar_t, char, std::mbstate_t>(""));
	try
	{
		return conv.from_bytes(gbk);          // 真正转换
	}
	catch (const std::range_error&)
	{
		throw std::runtime_error("gbk_to_utf16: 遇到非法 GBK 字节流");
	}
}

std::string GetMainModulePath()
{
	CHAR szFileName[MAX_PATH] = {};
	DWORD length = GetModuleFileNameA(GetModuleHandle(NULL), szFileName, MAX_PATH);

	if (GetLastError() != ERROR_SUCCESS)
		return "";

	while (szFileName[length] != '\\') --length;

	szFileName[length] = 0;

	return szFileName;
}

std::string GetSystemPath()
{
	CHAR szFileName[MAX_PATH] = {};
	DWORD length = GetSystemDirectoryA(szFileName, MAX_PATH);

	if (GetLastError() != ERROR_SUCCESS)
		return "";

	while (szFileName[length] != '\\') --length;

	szFileName[length] = 0;

	return szFileName;
}

#pragma unmanaged
void DLL SetConsoleReady()
{
#pragma warning(disable : 4996)
	AllocConsole();
	freopen("CON", "r", stdin);
	freopen("CON", "w", stdout);
	freopen("CON", "w", stderr);
}

bool DLL RedistStdout(HANDLE hRedist)
{
	// 1. 将 Win32 句柄转换为 CRT 文件描述符
	// 注意：_O_TEXT 适合文本输出，如果输出包含二进制数据可考虑 _O_BINARY
	int pipeFd = _open_osfhandle((intptr_t)hRedist, _O_WRONLY | _O_TEXT);
	if (pipeFd == -1) {
		return false;
	}

	freopen("nul", "w", stdout);

	// 2. 关键步骤：强制 stdout 的文件描述符指向管道
	if (_dup2(pipeFd, _fileno(stdout)) == -1) {
		return false;
	}

	setvbuf(stdout, NULL, _IONBF, 0);
	return true;
}

bool InitDebuggerDriver()
{
	if (hDevice != INVALID_HANDLE_VALUE) return true;

	auto arrayNt = ReadSyscallNt();
	auto arrayWin32u = ReadSyscallWin32u();

	std::string modulePath = GetMainModulePath() + '\\';
	std::string pdbPath = modulePath + "ntoskrnl.pdb";

	int step = 0;

	printf("开始下载系统符号文件...\n");

	if (!download_symbol((GetSystemPath() + "\\System32\\ntoskrnl.exe").c_str(), pdbPath.c_str()))
	{
		printf("符号下载失败\n");
		return 0;
	}
	else
	{
		printf("符号下载成功!\n");
	}

	printf("符号下载完成，开始检查PDB文件完整性...\n");

	// 检查下载的PDB文件完整性
	PDBValidationInfo pdbInfo;
	PDBValidationResult result = ValidatePDBFile(pdbPath.c_str(), pdbInfo);

	if (result != PDBValidationResult::Success)
	{
		printf("PDB文件完整性检查失败: %s\n", pdbInfo.errorMessage.c_str());
		if (!pdbInfo.errorMessage.empty())
		{
			printf("错误详情: %s\n", pdbInfo.errorMessage.c_str());
		}
		printf("建议重新下载符号文件\n");
		return false;
	}

	// 检查是否可用于调试
	if (IsPDBFileUsableForDebugging("ntoskrnl.pdb"))
	{
		printf("PDB文件可用于调试！\n");
	}
	else
	{
		printf("警告: PDB文件可能无法用于完整调试\n");
	}

	LPVOID zwCreateFileRVA = SearchRVA("ZwCreateFile", pdbPath.c_str());
	LPVOID kiServiceTableRVA = SearchRVA("KeServiceDescriptorTable", pdbPath.c_str());
	LPVOID mmCopyVirtualMemoryRVA = SearchRVA("MmCopyVirtualMemory", pdbPath.c_str());
	LPVOID psSuspendProcessRVA = SearchRVA("PsSuspendProcess", pdbPath.c_str());
	LPVOID psResumeProcessRVA = SearchRVA("PsResumeProcess", pdbPath.c_str());
	LPVOID dbgkpSetProcessDebugObjectRVA = SearchRVA("DbgkpSetProcessDebugObject", pdbPath.c_str());
	LPVOID dbgkCopyProcessDebugPortRVA = SearchRVA("DbgkCopyProcessDebugPort", pdbPath.c_str());
	LPVOID dbgkClearProcessDebugObjectRVA = SearchRVA("DbgkClearProcessDebugObject", pdbPath.c_str());
	LPVOID dbgkCreateThreadRVA = SearchRVA("DbgkCreateThread", pdbPath.c_str());
	LPVOID dbgkExitThreadRVA = SearchRVA("DbgkExitThread", pdbPath.c_str());
	LPVOID dbgkExitProcessRVA = SearchRVA("DbgkExitProcess", pdbPath.c_str());
	LPVOID dbgkMapViewOfSectionRVA = SearchRVA("DbgkMapViewOfSection", pdbPath.c_str());
	LPVOID dbgkUnMapViewOfSectionRVA = SearchRVA("DbgkUnMapViewOfSection", pdbPath.c_str());
	LPVOID dbgkForwardExceptionRVA = SearchRVA("DbgkForwardException", pdbPath.c_str());
	LPVOID ntDebugActiveProcessRVA = SearchRVA("NtDebugActiveProcess", pdbPath.c_str());
	LPVOID ntQueryInformationProcessRVA = SearchRVA("NtQueryInformationProcess", pdbPath.c_str());
	LPVOID ntQueryInformationThreadRVA = SearchRVA("NtQueryInformationThread", pdbPath.c_str());
	LPVOID ntSetInformationThreadRVA = SearchRVA("NtSetInformationThread", pdbPath.c_str());
	LPVOID ntQueryObjectRVA = SearchRVA("NtQueryObject", pdbPath.c_str());
	LPVOID ntTerminateProcessRVA = SearchRVA("NtTerminateProcess", pdbPath.c_str());
	LPVOID processDebugPortOffset = SearchFieldOffset("_EPROCESS", "DebugPort", pdbPath.c_str());
	LPVOID heapFlagsOffset = SearchFieldOffset("_HEAP", "Flags", pdbPath.c_str());
	LPVOID heapForceFlagsOffset = SearchFieldOffset("_HEAP", "ForceFlags", pdbPath.c_str());
	LPVOID processPebOffset = SearchFieldOffset("_EPROCESS", "Peb", pdbPath.c_str());
	LPVOID processInheritedFromUniqueProcessIdOffset = SearchFieldOffset("_EPROCESS", "InheritedFromUniqueProcessId", pdbPath.c_str());
	LPVOID threadProcessOffset = SearchFieldOffset("_KTHREAD", "Process", pdbPath.c_str());
	LPVOID keServiceDescriptorTableShadowRVA = SearchRVA("KeServiceDescriptorTableShadow", pdbPath.c_str());
	LPVOID DirectoryTableBaseRVA = SearchFieldOffset("_KPROCESS", "Pcb.DirectoryTableBase", pdbPath.c_str());
	LPVOID ntdll_DbgBreakPoint = GetProcAddress(GetModuleHandleA("ntdll.dll"), "DbgBreakPoint");

	printf("RVA of ZwCreateFile = %p\n", zwCreateFileRVA);
	printf("RVA of KeServiceDescriptorTable = %p\n", kiServiceTableRVA);
	printf("RVA of DirectoryTableBase in EPROCESS = %p\n", DirectoryTableBaseRVA);
	printf("RVA of MmCopyVirtualMemory = %p\n", mmCopyVirtualMemoryRVA);
	printf("RVA of PsSuspendProcess = %p\n", psSuspendProcessRVA);
	printf("RVA of PsResumeProcess = %p\n", psResumeProcessRVA);
	printf("Address of DbgBreakPoint in ntdll.dll = %p\n", ntdll_DbgBreakPoint);
	printf("RVA of DbgkpSetProcessDebugObject = %p\n", dbgkpSetProcessDebugObjectRVA);
	printf("RVA of DbgkCopyProcessDebugPort = %p\n", dbgkCopyProcessDebugPortRVA);
	printf("RVA of DbgkClearProcessDebugObject = %p\n", dbgkClearProcessDebugObjectRVA);
	printf("RVA of DbgkCreateThread = %p\n", dbgkCreateThreadRVA);
	printf("RVA of DbgkExitThread = %p\n", dbgkExitThreadRVA);
	printf("RVA of DbgkExitProcess = %p\n", dbgkExitProcessRVA);
	printf("RVA of DbgkMapViewOfSection = %p\n", dbgkMapViewOfSectionRVA);
	printf("RVA of DbgkUnMapViewOfSection = %p\n", dbgkUnMapViewOfSectionRVA);
	printf("RVA of DbgkForwardException = %p\n", dbgkForwardExceptionRVA);
	printf("RVA of NtDebugActiveProcess = %p\n", ntDebugActiveProcessRVA);
	printf("RVA of NtQueryInformationProcess = %p\n", ntQueryInformationProcessRVA);
	printf("RVA of NtQueryInformationThread = %p\n", ntQueryInformationThreadRVA);
	printf("RVA of NtSetInformationThread = %p\n", ntSetInformationThreadRVA);
	printf("RVA of NtQueryObject = %p\n", ntQueryObjectRVA);
	printf("RVA of NtTerminateProcess = %p\n", ntTerminateProcessRVA);
	printf("RVA of ProcessDebugPort = %p\n", processDebugPortOffset);
	printf("RVA of HeapFlags = %p\n", heapFlagsOffset);
	printf("RVA of HeapForceFlags = %p\n", heapForceFlagsOffset);
	printf("RVA of ProcessPeb = %p\n", processPebOffset);
	printf("RVA of ProcessInheritedFromUniqueProcessId = %p\n", processInheritedFromUniqueProcessIdOffset);
	printf("RVA of ThreadProcess = %p\n", threadProcessOffset);
	printf("RVA of KeServiceDescriptorTableShadow = %p\n", keServiceDescriptorTableShadowRVA);

	LPCWSTR pServiceName = NULL;
	LPCSTR pDriverName = NULL;
	LPCWSTR pDriverDeviceName = NULL;

	if (IsIntelCPU())
	{
		pServiceName = pServiceNameIntel;
		pDriverName = pDriverNameIntel;
		pDriverDeviceName = pDriverDeviceNameIntel;
	}
	else if (IsAMDCPU())
	{
		pServiceName = pServiceNameAMD;
		pDriverName = pDriverNameAMD;
		pDriverDeviceName = pDriverDeviceNameAMD;
	}
	else
	{
		printf("Unkonwn CPU!\n");
		return false;
	}

	std::wstring driverPath = gbk_to_utf16(modulePath + pDriverName);

	do
	{
		StopNTDriverV1(pServiceName);
		RemoveNTDriverV1(pServiceName);

		if (InstallNTDriverV1(driverPath.c_str(), pServiceName))
		{
			printf("驱动安装失败！\n");
			break;
		}

		++step;

		if (StartNTDriverV1(pServiceName))
		{
			printf("驱动启动失败！\n");
			break;
		}

		++step;

		printf("驱动安装并启动成功！\n");

		hDevice = CreateFileW(pDriverDeviceName, FILE_ALL_ACCESS, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

		if (hDevice == INVALID_HANDLE_VALUE)
		{
			printf("无法打开驱动设备！，错误代码 = %u\n", GetLastError());
			break;
		}

		++step;

		KernelRvaInfo rvaInfo = {};

		rvaInfo.KeServiceDescriptorTableRVA = kiServiceTableRVA;
		rvaInfo.ZwCreateFileRVA = zwCreateFileRVA;
		rvaInfo.DirectoryTableBaseRVA = DirectoryTableBaseRVA;
		rvaInfo.MmCopyVirtualMemoryRVA = mmCopyVirtualMemoryRVA;
		rvaInfo.PsSuspendProcessRVA = psSuspendProcessRVA;
		rvaInfo.PsResumeProcessRVA = psResumeProcessRVA;
		rvaInfo.ntdll_DbgBreakPoint = ntdll_DbgBreakPoint;
		rvaInfo.DbgkpSetProcessDebugObjectRVA = dbgkpSetProcessDebugObjectRVA;
		rvaInfo.DbgkCopyProcessDebugPortRVA = dbgkCopyProcessDebugPortRVA;
		rvaInfo.DbgkClearProcessDebugObjectRVA = dbgkClearProcessDebugObjectRVA;
		rvaInfo.DbgkCreateThreadRVA = dbgkCreateThreadRVA;
		rvaInfo.DbgkExitThreadRVA = dbgkExitThreadRVA;
		rvaInfo.DbgkExitProcessRVA = dbgkExitProcessRVA;
		rvaInfo.DbgkMapViewOfSectionRVA = dbgkMapViewOfSectionRVA;
		rvaInfo.DbgkUnMapViewOfSectionRVA = dbgkUnMapViewOfSectionRVA;
		rvaInfo.DbgkForwardExceptionRVA = dbgkForwardExceptionRVA;
		rvaInfo.NtDebugActiveProcessRVA = ntDebugActiveProcessRVA;
		rvaInfo.NtQueryInformationProcessRVA = ntQueryInformationProcessRVA;
		rvaInfo.NtQueryInformationThreadRVA = ntQueryInformationThreadRVA;
		rvaInfo.NtSetInformationThreadRVA = ntSetInformationThreadRVA;
		rvaInfo.NtQueryObjectRVA = ntQueryObjectRVA;
		rvaInfo.NtTerminateProcessRVA = ntTerminateProcessRVA;
		rvaInfo.ProcessDebugPortOffset = processDebugPortOffset;
		rvaInfo.HeapFlagsOffset = heapFlagsOffset;
		rvaInfo.HeapForceFlagsOffset = heapForceFlagsOffset;
		rvaInfo.ProcessPebOffset = processPebOffset;
		rvaInfo.ProcessInheritedFromUniqueProcessIdOffset = processInheritedFromUniqueProcessIdOffset;
		rvaInfo.ThreadProcessOffset = threadProcessOffset;
		rvaInfo.KeServiceDescriptorTableShadowRVA = keServiceDescriptorTableShadowRVA;

		if (!DeviceIoControl(hDevice, IOCTL_SET_KERNEL_RVA, &rvaInfo, sizeof rvaInfo, NULL, 0, NULL, NULL))
		{
			printf("设置内核RVA信息失败！\n");
			break;
		}

		for (SIZE_T index = 0; index < arrayNt.size(); ++index)
		{
			SyscallIdx& item = arrayNt[index];

			SyscallIndexIn in = {};
			strncpy_s(in.functionName, item.functionName.c_str(), sizeof in.functionName);
			in.index = item.index;

			if (!DeviceIoControl(hDevice, IOCTL_SET_SYSCALL_INDEX, &in, sizeof in, NULL, 0, NULL, NULL))
			{
				printf("设置Syscall Index信息失败！\n");
				break;
			}
			else
			{
				printf("设置Syscall Index信息成功！   function name = %s, index = %u\n", item.functionName.c_str(), item.index);
			}
		}

		for (SIZE_T index = 0; index < arrayWin32u.size(); ++index)
		{
			SyscallIdx& item = arrayWin32u[index];

			SyscallIndexIn in = {};
			strncpy_s(in.functionName, item.functionName.c_str(), sizeof in.functionName);
			in.index = item.index;

			if (!DeviceIoControl(hDevice, IOCTL_SET_SYSCALL_INDEX, &in, sizeof in, NULL, 0, NULL, NULL))
			{
				printf("设置Syscall Index信息失败！\n");
				break;
			}
			else
			{
				printf("设置Syscall Index信息成功！   function name = %s, index = %u\n", item.functionName.c_str(), item.index);
			}
		}

		if (!DeviceIoControl(hDevice, IOCTL_START_VM_AND_HOOK, NULL, 0, NULL, 0, NULL, NULL))
		{
			printf("进入虚拟化失败！\n");
			break;
		}

		++step;

		atexit(DeinitDebuggerDriver);

		return true;

	} while (false);

	switch (step)
	{
	case 4:
		DeviceIoControl(hDevice, IOCTL_STOP_VM_AND_UNHOOK, NULL, 0, NULL, 0, NULL, NULL);
		break;
	case 3:
		CloseHandle(hDevice);
	case 2:
		if (StopNTDriverV1(pServiceName))
			printf("驱动停止失败！\n");
	case 1:
		if (RemoveNTDriverV1(pServiceName))
			printf("驱动卸载失败！\n");
	default:
		break;
	}

	return false;
}

void DeinitDebuggerDriver()
{
	if (hDevice != INVALID_HANDLE_VALUE)
	{
		DeviceIoControl(hDevice, IOCTL_STOP_VM_AND_UNHOOK, NULL, 0, NULL, 0, NULL, NULL);
		CloseHandle(hDevice);
		hDevice = INVALID_HANDLE_VALUE;

		LPCWSTR pServiceName = NULL;
		LPCSTR pDriverName = NULL;
		LPCWSTR pDriverDeviceName = NULL;

		if (IsIntelCPU())
		{
			pServiceName = pServiceNameIntel;
			pDriverName = pDriverNameIntel;
			pDriverDeviceName = pDriverDeviceNameIntel;
		}
		else if (IsAMDCPU())
		{
			pServiceName = pServiceNameAMD;
			pDriverName = pDriverNameAMD;
			pDriverDeviceName = pDriverDeviceNameAMD;
		}
		else
		{
			printf("Unkonwn CPU!\n");
			return;
		}

		if (StopNTDriverV1(pServiceName))
			printf("驱动停止失败！\n");
		if (RemoveNTDriverV1(pServiceName))
			printf("驱动卸载失败！\n");
	}
}


void HookFunction(PVOID pOriginAddr, PVOID pGotoAddr, UINT64 processId)
{
	if (IsIntelCPU() && !IntelCpuIsInVirtualization()) return;
	if (IsAMDCPU() && !AMDCpuIsInVirtualization()) return;
	if (IsIntelCPU())
	{
		EptProcessHookRecordIn record = {};
		record.processId = processId;
		record.pOriginVirtAddr = pOriginAddr;
		record.pGotoVirtAddr = pGotoAddr;

		if (!DeviceIoControl(hDevice, IOCTL_ADD_HOOK, &record, sizeof record, NULL, 0, NULL, NULL))
		{
			printf("HOOK 进程内存 失败！\n");
			return;
		}
	}
	else if (IsAMDCPU())
	{
		NptProcessHookRecordIn record = {};
		record.processId = processId;
		record.pOriginVirtAddr = pOriginAddr;
		record.pGotoVirtAddr = pGotoAddr;

		if (!DeviceIoControl(hDevice, IOCTL_ADD_HOOK, &record, sizeof record, NULL, 0, NULL, NULL))
		{
			printf("HOOK 进程内存 失败！\n");
			return;
		}
	}
	else
	{
		return;
	}
}

void UnhookFunction(PVOID pOriginAddr, PVOID pGotoAddr, UINT64 processId)
{
	if (IsIntelCPU() && !IntelCpuIsInVirtualization()) return;
	if (IsAMDCPU() && !AMDCpuIsInVirtualization()) return;

	if (!VirtualUnlock(pOriginAddr, 1))
		printf("页面解锁失败！\n");
	if (!VirtualUnlock(pGotoAddr, 1))
		printf("页面解锁失败！\n");
	if (IsIntelCPU())
	{
		EptProcessHookRecordIn record = {};
		record.processId = processId;
		record.pOriginVirtAddr = pOriginAddr;
		record.pGotoVirtAddr = pGotoAddr;

		if (!DeviceIoControl(hDevice, IOCTL_REMOVE_HOOK, &record, sizeof record, NULL, 0, NULL, NULL))
		{
			printf("HOOK 进程内存 失败！\n");
			return;
		}
	}
	else if (IsAMDCPU())
	{
		NptProcessHookRecordIn record = {};
		record.processId = processId;
		record.pOriginVirtAddr = pOriginAddr;
		record.pGotoVirtAddr = pGotoAddr;

		if (!DeviceIoControl(hDevice, IOCTL_REMOVE_HOOK, &record, sizeof record, NULL, 0, NULL, NULL))
		{
			printf("HOOK 进程内存 失败！\n");
			return;
		}
	}
	else
	{
		return;
	}
}
