#include "fish-internal.h"
#include <cstdio>

// The runner supplies an isolated working directory and an empty profile.
int main()
{
	wchar_t path[MAX_PATH];
	if(!GetFullPathNameW(L"legacy-scope.ini", MAX_PATH, path, nullptr))
		return 1;
	CBlowIni ini(path);
	bool cbc = false;
	bool unreadable = false;
	if(!WritePrivateProfileStringW(L"nick", L"key", L"global-key", path))
		return 1;
	if(ini.GetBlowKey("network", "nick", cbc, &unreadable) != "global-key" || unreadable)
		return 1;

	if(!WritePrivateProfileStringW(L"network:nick", L"key", L"+OK broken", path))
		return 1;
	if(!ini.GetBlowKey("network", "nick", cbc, &unreadable).empty() || !unreadable)
	{
		std::fputs("Unreadable network key did not block global fallback.\n", stderr);
		return 1;
	}
	if(!WritePrivateProfileStringW(L"network:alias", L"Alias", L"nick", path))
		return 1;
	if(!ini.GetBlowKey("network", "alias", cbc, &unreadable).empty() || !unreadable)
		return 1;
	if(!WritePrivateProfileStringW(L"network:nick", L"key", L"network-key", path))
		return 1;
	return ini.GetBlowKey("network", "alias", cbc, &unreadable) == "network-key" && !unreadable ? 0 : 1;
}
