#ifndef DEBUG_HIDE_H
#define DEBUG_HIDE_H

#include "main.h"

extern ULONG g_DH_DebugMask;

namespace DebugHide
{
	void Install(GlobalManager* pGlobalManager);
	void Uninstall(GlobalManager* pGlobalManager);
	void InstallWin32k(GlobalManager* pGlobalManager);
	void UninstallWin32k(GlobalManager* pGlobalManager);
}

#endif
