#ifndef SYSCALL_READER_H
#define SYSCALL_READER_H

#include <string>
#include <vector>

struct SyscallIdx
{
	std::string functionName;
	unsigned int index;
};

std::vector<SyscallIdx> ReadSyscallNt();
std::vector<SyscallIdx> ReadSyscallWin32u();

#endif
