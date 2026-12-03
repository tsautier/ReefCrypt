#include "fish-internal.h"
#include <cstdio>
#include <openssl/provider.h>

// The runner supplies an isolated working directory and an empty profile.
int main(int argc, char** argv)
{
	// Same call the injector makes, so the "+OK " values below really go through Blowfish.
	if(argc < 2 || !OSSL_PROVIDER_load(nullptr, argv[1]))
	{
		std::fputs("Could not load the OpenSSL legacy provider.\n", stderr);
		return 1;
	}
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
	// A well-formed "+OK " value whose last block is truncated is also unreadable (runs real crypto).
	std::string encrypted;
	if(!blowfish_encrypt("network-key", encrypted, "blowinikey"))
		return 1;
	const std::wstring truncated = L"+OK " + std::wstring(encrypted.begin(), encrypted.end()) + L"abc";
	if(!WritePrivateProfileStringW(L"network:nick", L"key", truncated.c_str(), path))
		return 1;
	if(!ini.GetBlowKey("network", "nick", cbc, &unreadable).empty() || !unreadable)
	{
		std::fputs("Truncated encrypted key was accepted.\n", stderr);
		return 1;
	}
	if(!WritePrivateProfileStringW(L"network:alias", L"Alias", L"nick", path))
		return 1;
	if(!ini.GetBlowKey("network", "alias", cbc, &unreadable).empty() || !unreadable)
		return 1;
	// A real, decryptable "+OK " value must be read back as the plaintext key.
	const std::wstring valid = L"+OK " + std::wstring(encrypted.begin(), encrypted.end());
	if(!WritePrivateProfileStringW(L"network:nick", L"key", valid.c_str(), path))
		return 1;
	if(ini.GetBlowKey("network", "nick", cbc, &unreadable) != "network-key" || unreadable)
	{
		std::fputs("Encrypted key was not decrypted.\n", stderr);
		return 1;
	}
	return ini.GetBlowKey("network", "alias", cbc, &unreadable) == "network-key" && !unreadable ? 0 : 1;
}
