#include "fish-internal.h"
#include <cassert>

int main()
{
	wchar_t path[MAX_PATH];
	assert(GetFullPathNameW(L"scope-test.ini", MAX_PATH, path, nullptr));
	CBlowIni ini(path);
	const std::string first(64, '1'), second(64, '2');
	// A caller must pass the same normalized network token mIRC exposes.
	for(const auto network : {"net[a", "net]a", "net~a"})
	{
		assert(!ini.SetAeadKey(network, "normal", first));
		assert(ini.GetAeadKey(network, "normal").empty());
	}
	assert(ini.SetAeadKey("net-a", "normal", first));
	assert(ini.SetAeadKey("net.a", "normal", second));
	assert(ini.GetAeadKey("net-a", "normal") == first);
	assert(ini.GetAeadKey("net.a", "normal") == second);
	assert(ini.SetAeadKey("net", "nick[a", first));
	assert(ini.SetAeadKey("net", "nick]a", second));
	assert(ini.GetAeadKey("net", "Nick[a") == first);
	assert(ini.GetAeadKey("net", "nick]a") == second);
	assert(ini.GetAeadKey("net", "nick~a").empty());
	assert(ini.HasAeadKeyForTarget("nick{a"));
	assert(ini.SetAeadKey("net", "nick[a", {}));
	assert(ini.GetAeadKey("net", "nick]a") == second);
	assert(ini.SetAeadKey("net", "nick]a", {}));
	assert(!ini.HasAeadKeyForTarget("nick~a"));

	// Retain unambiguous pre-upgrade profiles. Ambiguous historical entries
	// must block cleartext, but cannot select an encryption or decryption key.
	assert(WritePrivateProfileStringW(L"net:normal", L"aead_key", L"old", path));
	assert(ini.GetAeadKey("net", "normal") == "old");
	assert(WritePrivateProfileStringW(L"net:nick~a", L"aead_key", L"ambiguous", path));
	for(const auto contact : {"nick[a", "nick]a", "nick~a"})
	{
		assert(ini.GetAeadKey("net", contact).empty());
		assert(ini.HasAeadKeyForTarget(contact));
	}
	assert(ini.SetAeadKey("net", "nick[a", first));
	assert(ini.GetAeadKey("net", "nick[a") == first);
	assert(ini.GetAeadKey("net", "nick]a").empty());
}
