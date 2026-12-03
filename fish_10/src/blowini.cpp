#include "fish-internal.h"
#include <cwchar>
#include <string_view>
#include <time.h>
#include <openssl/crypto.h>

#define INI_SECTION L"FiSH"

static constexpr wchar_t ALIAS_ITEM[] = L"Alias";
static constexpr wchar_t AEAD_KEY_ITEM[] = L"aead_key";
static constexpr std::string_view AEAD_WRAP_PREFIX = "+OK ";

template <typename String>
static void WipeString(String& a_value)
{
	if(!a_value.empty())
		OPENSSL_cleanse(a_value.data(), a_value.size() * sizeof(a_value[0]));
	a_value.clear();
}

static constexpr int MAX_ALIAS_HOPS = 8;

static bool IsAliasContact(const std::string& a_contact)
{
	return !a_contact.empty() && a_contact.find_first_of(": \t\r\n") == std::string::npos;
}


static bool IsAeadName(const std::string& a_name)
{
	if(a_name.empty())
		return false;
	for(unsigned char l_char : a_name)
	{
		if(l_char <= ' ' || l_char == ':' || l_char == 127)
			return false;
	}
	return true;
}


// The socket and mIRC script supply the normalized NETWORK token. Reject
// other input at the storage boundary so profile escaping cannot alias it.
static bool IsAeadNetwork(const std::string& network)
{
	return !network.empty() && network.find_first_not_of(
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") == std::string::npos;
}


// Older profiles replace both square brackets with a tilde in section names.
// Use a reserved section namespace for those three characters. All other
// contacts keep their existing directly editable network:contact sections.
static constexpr std::wstring_view AeadSectionPrefix = L":aead:";

static std::string AeadSection(const std::string& network, const std::string& contact)
{
	if(contact.find_first_of("[]~") == std::string::npos)
		return network + ":" + contact;
	constexpr char digits[] = "0123456789abcdef";
	std::string section = ":aead:" + network + ":";
	for(unsigned char byte : contact)
	{
		if(byte >= 'A' && byte <= 'Z')
			byte += 'a' - 'A';
		section += digits[byte >> 4];
		section += digits[byte & 15];
	}
	return section;
}


static std::wstring AeadSectionContact(std::wstring_view section, UINT codePage)
{
	const bool encoded = section.starts_with(AeadSectionPrefix);
	if(encoded)
		section.remove_prefix(AeadSectionPrefix.size());
	const auto separator = section.find(L':');
	if(separator == 0 || separator == std::wstring_view::npos)
		return {};
	const auto contact = section.substr(separator + 1);
	if(!encoded)
		return std::wstring(contact);

	constexpr std::wstring_view digits = L"0123456789abcdef";
	if(contact.size() % 2)
		return {};
	std::string bytes;
	for(size_t i = 0; i < contact.size(); i += 2)
	{
		const auto high = digits.find(contact[i]);
		const auto low = digits.find(contact[i + 1]);
		if(high == digits.npos || low == digits.npos)
			return {};
		bytes += static_cast<char>((high << 4) | low);
	}
	return UnicodeFromCp(codePage, bytes);
}


static std::wstring FoldAeadTarget(std::wstring a_target)
{
	// For fail-closed detection, cover the legacy INI aliases as well as
	// RFC 1459 equivalences. A match here never selects a key for encryption.
	for(wchar_t& l_char : a_target)
	{
		if(l_char == L'[' || l_char == L']' || l_char == L'{' || l_char == L'}' || l_char == L'^')
			l_char = L'~';
		else if(l_char == L'\\')
			l_char = L'|';
	}
	return a_target;
}


CBlowIni::CBlowIni(std::wstring a_iniPath)
{
	SetIniPath(a_iniPath);

	m_iniBlowKey = "blowinikey\0ADDITIONAL SPACE FOR CUSTOM BLOW.INI PASSWORD";
	// well, it's open source now, but hex editing the DLL might still
	// be easier in some cases.
}


void CBlowIni::SetIniPath(std::wstring a_iniPath)
{
	m_iniPath = a_iniPath;
	// allow no_legay setting to be read in GetBool call... *hack*:
	m_noLegacy = false;
	m_noLegacy = GetBool(L"no_legacy", false);
}


bool CBlowIni::IsWritable() const
{
	wchar_t l_buf[20] = {0};
	swprintf_s(l_buf, 19, L"%lld", time(nullptr));

	return (::WritePrivateProfileStringW(L"Test", L"StartUp", l_buf, m_iniPath.c_str()) != 0);
}


std::wstring CBlowIni::GetStringW(const wchar_t* a_key, const wchar_t* a_default) const
{
	wchar_t l_buf[4096] = {0};

	::GetPrivateProfileStringW(INI_SECTION, a_key, a_default, l_buf, 4095, m_iniPath.c_str());

	return l_buf;
}


std::string CBlowIni::GetString(const wchar_t* a_key, const wchar_t* a_default) const
{
	return UnicodeToCp(CP_UTF8, GetStringW(a_key, a_default));
}


bool CBlowIni::GetBool(const wchar_t* a_key, bool a_default) const
{
	const std::wstring l_val = GetStringW(a_key, (a_default ? L"1" : L"0"));

	return (l_val.empty() ? a_default : (l_val[0] != L'0' && l_val[0] != L'n' && l_val[0] != L'N'));
}


size_t CBlowIni::MaxKeyLength(bool a_cbc) const
{
	// Only ECB supports the legacy OpenSSL key schedule extension up to 72 bytes.
	return (a_cbc || GetBool(L"enforce_max_key_length", true)) ? 56 : 72;
}


int CBlowIni::GetInt(const wchar_t* a_key, int a_default) const
{
	return ::GetPrivateProfileIntW(INI_SECTION, a_key, a_default, m_iniPath.c_str());
}


bool CBlowIni::SetInt(const wchar_t* a_key, int a_value) const
{
	wchar_t l_buf[20] = {0};
	swprintf_s(l_buf, 19, L"%d", a_value);

	return (::WritePrivateProfileStringW(INI_SECTION, a_key, l_buf, m_iniPath.c_str()) != FALSE);
}


std::string CBlowIni::FixContactName(const std::string& a_name)
{
	std::string l_result;

	l_result.reserve(a_name.size());

	for(size_t p = 0; p < a_name.size(); p++)
	{
		l_result += (a_name[p] == '[' || a_name[p] == ']' ? '~' : a_name[p]);
	}

	return l_result;
}


std::string CBlowIni::GetBlowKey(const std::string& a_name, bool& ar_cbc, bool& ar_keyUnreadable) const
{
	const std::string l_iniSection = FixContactName(a_name);
	std::string l_blowKey;

	if(m_noLegacy)
	{
		const std::wstring l_iniSectionW = UnicodeFromCp(CP_UTF8, l_iniSection);

		wchar_t l_buf[4096] = {0};
		::GetPrivateProfileStringW(l_iniSectionW.c_str(), L"key", L"", l_buf, 4095, m_iniPath.c_str());

		l_blowKey = UnicodeToCp(CP_UTF8, l_buf);
	}
	else
	{
		const std::string l_ansiFileName = UnicodeToCp(CP_ACP, m_iniPath);
		char l_buf[4096] = {0};

		// use ANSI to maintain backwards compatibility to old blow.ini / fish.dlls.
		::GetPrivateProfileStringA(l_iniSection.c_str(), "key", "", l_buf, 4095, l_ansiFileName.c_str());

		if(*l_buf == 0)
		{
			// fallback for INI filenames with non-ANSI characters:
			const std::wstring l_iniSectionW = UnicodeFromCp(CP_ACP, l_iniSection);

			wchar_t l_buf[4096] = {0};
			::GetPrivateProfileStringW(l_iniSectionW.c_str(), L"key", L"", l_buf, 4095, m_iniPath.c_str());

			l_blowKey = UnicodeToCp(CP_ACP, l_buf);
		}
		else
		{
			l_blowKey = l_buf;
		}
	}

	const bool l_obfuscated = l_blowKey.find("+OK ") == 0;
	if(l_obfuscated)
	{
		if(blowfish_decrypt(l_blowKey.substr(4), l_blowKey, m_iniBlowKey) != 0 || l_blowKey.empty())
		{
			l_blowKey.clear();
			ar_keyUnreadable = true;
		}
	}

	ar_cbc = GetSectionBool(a_name, L"cbc", false);
	// An obfuscated CBC key with a separate mode flag can itself start with "cbc:".
	if(!ar_cbc || !l_obfuscated)
		ar_cbc = HasCBCPrefix(l_blowKey, true) || ar_cbc;

	return l_blowKey;
}


std::string CBlowIni::FindBlowKey(const std::string& a_network, const std::string& a_contact,
	bool& ar_cbc, std::string& ar_alias, bool& ar_keyUnreadable) const
{
	const UINT l_codePage = m_noLegacy ? CP_UTF8 : CP_ACP;
	const std::string l_networkSection = a_network + ":" + a_contact;
	ar_cbc = false;
	ar_alias = UnicodeToCp(l_codePage, GetSectionValue(l_networkSection, ALIAS_ITEM));
	if(!ar_alias.empty())
		return {};

	std::string l_result = GetBlowKey(l_networkSection, ar_cbc, ar_keyUnreadable);
	// Only an absent network key permits fallback to the global contact.
	if(!m_noLegacy && l_result.empty() && !ar_keyUnreadable)
	{
		ar_alias = UnicodeToCp(l_codePage, GetSectionValue(a_contact, ALIAS_ITEM));
		if(!ar_alias.empty())
		{
			ar_cbc = false;
			return {};
		}
		l_result = GetBlowKey(a_contact, ar_cbc, ar_keyUnreadable);
	}

	return l_result;
}


std::string CBlowIni::ResolveBlowKey(const std::string& a_network, const std::string& a_contact,
	bool& ar_cbc, bool& ar_aliasBroken, bool& ar_keyUnreadable) const
{
	// Alias= entries are no longer written, but older blow.ini files may still contain them.
	// Follow them a bounded number of hops; a chain that ends without a key is reported as
	// broken so callers can refuse to send plaintext instead of treating it as "no key".
	// A key that exists but cannot be read is reported through ar_keyUnreadable instead.
	std::string l_contact = a_contact, l_alias;
	ar_aliasBroken = false;

	for(int l_hop = 0; l_hop <= MAX_ALIAS_HOPS; l_hop++)
	{
		std::string l_key = FindBlowKey(a_network, l_contact, ar_cbc, l_alias, ar_keyUnreadable);
		if(l_alias.empty())
		{
			if(l_hop > 0 && l_key.empty() && !ar_keyUnreadable)
				break;
			return l_key;
		}
		if(!IsAliasContact(l_alias))
			break;
		l_contact = l_alias;
	}

	ar_cbc = false;
	ar_aliasBroken = true;
	return {};
}


std::string CBlowIni::GetBlowKey(const std::string& a_network, const std::string& a_contact,
	bool& ar_cbc, bool* ar_keyUnreadable, bool* ar_aliasBroken) const
{
	bool l_aliasBroken = false, l_keyUnreadable = false;
	std::string l_key = ResolveBlowKey(a_network, a_contact, ar_cbc, l_aliasBroken, l_keyUnreadable);
	if(ar_keyUnreadable)
		*ar_keyUnreadable = l_key.empty() && l_keyUnreadable;
	if(ar_aliasBroken)
		*ar_aliasBroken = l_aliasBroken;
	return l_key;
}


CBlowIni::AliasWriteResult CBlowIni::WriteBlowAlias(const std::string& a_network,
	const std::string& a_target, const std::string& a_source, bool a_trackNick) const
{
	if(!IsAliasContact(a_target) || !IsAliasContact(a_source))
		return AliasWriteResult::Error;

	bool l_cbc, l_aliasBroken, l_keyUnreadable = false;
	const std::string l_key = ResolveBlowKey(a_network, a_source, l_cbc, l_aliasBroken, l_keyUnreadable);
	if(l_key.empty())
		return AliasWriteResult::NoKey;

	const UINT l_codePage = m_noLegacy ? CP_UTF8 : CP_ACP;
	const std::wstring l_targetSection = UnicodeFromCp(l_codePage, FixContactName(a_target));
	const std::wstring l_sourceSection = UnicodeFromCp(l_codePage, FixContactName(a_source));
	if(::CompareStringW(LOCALE_INVARIANT, NORM_IGNORECASE,
		l_targetSection.c_str(), -1, l_sourceSection.c_str(), -1) == CSTR_EQUAL)
		return AliasWriteResult::Ok; // The target already owns the selected key.

	std::wstring l_dhMode;
	if(a_trackNick)
	{
		l_dhMode = GetSectionValue(a_network + ":" + a_source, L"dh1080_cbc");
		if(l_dhMode.empty() && !m_noLegacy)
			l_dhMode = GetSectionValue(a_source, L"dh1080_cbc");
	}

	// Copy the key (and its mode) so the target does not depend on the source section,
	// which may later be deleted, re-keyed or reused by somebody else.
	// The key was accepted when it was first stored, so do not re-apply the length limit.
	const std::string l_value = (l_cbc ? "cbc:" : "") + l_key;
	const auto l_write = [&](const std::string& a_section) {
		if(!WriteBlowKey(a_section, l_value, false))
			return false;
		if(a_trackNick)
			SetSectionValue(a_section, L"dh1080_cbc", l_dhMode.empty() ? nullptr : l_dhMode.c_str());
		return true;
	};
	bool l_success = l_write(a_network + ":" + a_target);
	if(!m_noLegacy)
		l_success = l_write(a_target) || l_success;
	return l_success ? AliasWriteResult::Ok : AliasWriteResult::Error;
}


bool CBlowIni::DeleteBlowKey(const std::string& a_name) const
{
	const std::string l_iniSection = FixContactName(a_name);
	bool l_success = true;

	if(m_noLegacy)
	{
		const std::wstring l_iniSectionW = UnicodeFromCp(CP_UTF8, l_iniSection);

		l_success = (::WritePrivateProfileStringW(l_iniSectionW.c_str(), nullptr, nullptr, m_iniPath.c_str()) != 0);
	}
	else
	{
		const std::string l_ansiFileName = UnicodeToCp(CP_ACP, m_iniPath);

		if(::WritePrivateProfileStringA(l_iniSection.c_str(), nullptr, nullptr, l_ansiFileName.c_str()) == 0)
		{
			// compatibility fallback, read above...
			const std::wstring l_iniSectionW = UnicodeFromCp(CP_ACP, l_iniSection);

			l_success = (::WritePrivateProfileStringW(l_iniSectionW.c_str(), nullptr, nullptr, m_iniPath.c_str()) != 0);
		}
	}

	return l_success;
}


bool CBlowIni::DeleteBlowKey(const std::string& a_network, const std::string& a_contact) const
{
	const std::string l_section = a_network + ":" + a_contact;
	bool l_result;
	if(GetSectionValue(l_section, AEAD_KEY_ITEM).empty())
	{
		l_result = DeleteBlowKey(l_section);
	}
	else
	{
		// Legacy removal must preserve the independently provisioned AEAD key.
		l_result = true;
		for(const wchar_t* l_item : {L"key", L"cbc", L"date", ALIAS_ITEM})
			l_result = SetSectionValue(l_section, l_item, nullptr) && l_result;
	}

	if(!m_noLegacy)
	{
		l_result = DeleteBlowKey(a_contact) || l_result;
	}

	return l_result;
}


std::string CBlowIni::GetAeadKey(const std::string& a_network, const std::string& a_contact) const
{
	if(!IsAeadNetwork(a_network) || !IsAeadName(a_contact))
		return {};
	std::wstring l_stored = GetSectionValue(AeadSection(a_network, a_contact), AEAD_KEY_ITEM);
	std::string l_value = UnicodeToCp(CP_UTF8, l_stored);
	WipeString(l_stored);
	if(!l_value.starts_with(AEAD_WRAP_PREFIX))
		return l_value; // Raw hexadecimal entries from earlier versions remain readable.

	// Wrapped like legacy keys with the blow.ini key.
	std::string l_key;
	const int l_result = blowfish_decrypt(l_value.substr(AEAD_WRAP_PREFIX.size()), l_key, m_iniBlowKey);
	WipeString(l_value);
	if(l_result != 0 || l_key.empty())
	{
		WipeString(l_key);
		// Leave invalid nonempty material to the caller so an explicit opt-in fails closed.
		return "invalid";
	}
	return l_key;
}


bool CBlowIni::HasAeadKeyForTarget(const std::string& a_contact) const
{
	if(!IsAeadName(a_contact))
		return false;
	const std::wstring l_target = FoldAeadTarget(UnicodeFromCp(m_noLegacy ? CP_UTF8 : CP_ACP, a_contact));
	constexpr DWORD l_maxSize = 1024 * 1024;
	std::vector<wchar_t> l_names(4096);
	for(;;)
	{
		const DWORD l_size = static_cast<DWORD>(l_names.size());
		const DWORD l_length = ::GetPrivateProfileSectionNamesW(l_names.data(), l_size, m_iniPath.c_str());
		if(l_length == 0 && !m_iniPath.empty())
		{
			// A temporarily unreadable profile is not evidence that a target is unprotected.
			const HANDLE l_file = ::CreateFileW(m_iniPath.c_str(), GENERIC_READ,
				FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
				FILE_ATTRIBUTE_NORMAL, nullptr);
			if(l_file == INVALID_HANDLE_VALUE)
				return true;
			::CloseHandle(l_file);
		}
		if(l_length < l_size - 2)
			break;
		if(l_size == l_maxSize)
			return true; // Incomplete enumeration cannot rule out an AEAD contact.
		l_names.resize(l_size * 2);
	}

	for(const wchar_t* l_section = l_names.data(); *l_section; l_section += std::wcslen(l_section) + 1)
	{
		const auto l_contact = FoldAeadTarget(AeadSectionContact(l_section, m_noLegacy ? CP_UTF8 : CP_ACP));
		if(::CompareStringW(LOCALE_INVARIANT, NORM_IGNORECASE, l_contact.c_str(), -1,
			l_target.c_str(), -1) != CSTR_EQUAL)
			continue;
		wchar_t l_value[2] = {};
		if(::GetPrivateProfileStringW(l_section, AEAD_KEY_ITEM, L"", l_value, _countof(l_value), m_iniPath.c_str()))
			return true;
	}
	return false;
}


bool CBlowIni::SetAeadKey(const std::string& a_network, const std::string& a_contact,
	const std::string& a_hex) const
{
	if(!IsAeadNetwork(a_network) || !IsAeadName(a_contact))
		return false;
	if(!a_hex.empty() && (a_hex.size() != 64 || a_hex.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos
		|| a_hex.find_first_not_of('0') == std::string::npos))
		return false;

	if(a_hex.empty())
		return SetSectionValue(AeadSection(a_network, a_contact), AEAD_KEY_ITEM, nullptr);

	// Store the key wrapped with the blow.ini key, like legacy keys.
	std::string l_wrapped;
	if(!blowfish_encrypt(a_hex, l_wrapped, m_iniBlowKey) || l_wrapped.empty())
	{
		WipeString(l_wrapped);
		return false; // Never store an unwrapped or empty key.
	}
	l_wrapped.insert(0, AEAD_WRAP_PREFIX);
	std::wstring l_value(l_wrapped.begin(), l_wrapped.end());
	WipeString(l_wrapped);
	const bool l_success = SetSectionValue(AeadSection(a_network, a_contact), AEAD_KEY_ITEM, l_value.c_str());
	WipeString(l_value);
	return l_success;
}


bool CBlowIni::WriteBlowKey(const std::string& a_name, const std::string& a_value, bool a_enforceMaxLength) const
{
	const std::string l_iniSection = FixContactName(a_name);
	std::wstring l_iniSectionW;
	std::string l_keyActual(a_value), l_keyValue;
	bool l_cbc = HasCBCPrefix(l_keyActual, true);

	if(l_keyActual.empty() || (a_enforceMaxLength && l_keyActual.size() > MaxKeyLength(l_cbc))
		|| l_keyActual.find_first_of("\r\n") != std::string::npos)
	{
		return false;
	}

	if(!blowfish_encrypt(l_keyActual, l_keyValue, m_iniBlowKey))
		return false;
	l_keyValue.insert(0, "+OK ");

	bool l_success = true;

	if(m_noLegacy)
	{
		l_iniSectionW = UnicodeFromCp(CP_UTF8, l_iniSection);
		const std::wstring l_keyValueW = UnicodeFromCp(CP_UTF8, l_keyValue);
		l_success = (::WritePrivateProfileStringW(l_iniSectionW.c_str(), L"key", l_keyValueW.c_str(), m_iniPath.c_str()) != 0);
	}
	else
	{
		const std::string l_ansiFileName = UnicodeToCp(CP_ACP, m_iniPath);
		l_iniSectionW = UnicodeFromCp(CP_ACP, l_iniSection);

		if(::WritePrivateProfileStringA(l_iniSection.c_str(), "key", l_keyValue.c_str(), l_ansiFileName.c_str()) == 0)
		{
			const std::wstring l_keyValueW = UnicodeFromCp(CP_ACP, l_keyValue);

			l_success = (::WritePrivateProfileStringW(l_iniSectionW.c_str(), L"key", l_keyValueW.c_str(), m_iniPath.c_str()) != 0);
		}
	}

	if(l_success)
	{
		wchar_t l_timeBuf[30] = {0};
		time_t l_time = time(nullptr);
		struct tm l_today;
		_localtime64_s(&l_today, &l_time);
		if(wcsftime(l_timeBuf, 29, L"%d/%m/%Y", &l_today) > 0)
		{
			::WritePrivateProfileStringW(l_iniSectionW.c_str(), L"date", l_timeBuf, m_iniPath.c_str());
		}
	}

	if(l_success && l_cbc)
	{
		::WritePrivateProfileStringW(l_iniSectionW.c_str(), L"cbc", L"1", m_iniPath.c_str());
	}
	else
	{
		// delete cbc entry
		::WritePrivateProfileStringW(l_iniSectionW.c_str(), L"cbc", nullptr, m_iniPath.c_str());
	}

	if(l_success && !GetSectionValue(a_name, ALIAS_ITEM).empty())
		l_success = SetSectionValue(a_name, ALIAS_ITEM, nullptr);

	return l_success;
}


bool CBlowIni::WriteBlowKey(const std::string& a_network, const std::string& a_contact, const std::string& a_value) const
{
	bool l_result = WriteBlowKey(a_network + ":" + a_contact, a_value);

	if(!m_noLegacy)
	{
		// (over)write key, legacy style:
		l_result = WriteBlowKey(a_contact, a_value) || l_result;
	}

	return l_result;
}


bool CBlowIni::GetSectionBool(const std::string& a_name, const wchar_t* a_key, bool a_default) const
{
	const std::string l_iniSection = FixContactName(a_name);
	int l_result = -1;

	if(!m_noLegacy)
	{
		const std::string l_ansiFileName = UnicodeToCp(CP_ACP, m_iniPath);
		const std::string l_iniKey = UnicodeToCp(CP_ACP, a_key);
		char l_buf[10] = {0};

		::GetPrivateProfileStringA(l_iniSection.c_str(), l_iniKey.c_str(),
			(a_default ? "1" : "0"), l_buf, 9, l_ansiFileName.c_str());

		l_result = (l_buf[0] != L'0' && l_buf[0] != L'n' && l_buf[0] != L'N' ? 1 : 0);
	}

	if(m_noLegacy || l_result == -1)
	{
		const std::wstring l_iniSectionW = UnicodeFromCp((m_noLegacy ? CP_UTF8 : CP_ACP), l_iniSection);
		wchar_t l_bufW[10] = {0};

		::GetPrivateProfileStringW(l_iniSectionW.c_str(), a_key,
			(a_default ? L"1" : L"0"), l_bufW, 9, m_iniPath.c_str());

		return (!*l_bufW ? a_default : (l_bufW[0] != L'0' && l_bufW[0] != L'n' && l_bufW[0] != L'N'));
	}

	return (l_result != 0);
}


bool CBlowIni::GetSectionBool(const std::string& a_network, const std::string& a_contact, const wchar_t* a_key, bool a_default) const
{
	if(m_noLegacy)
	{
		return GetSectionBool(a_network + ":" + a_contact, a_key, a_default);
	}
	else
	{
		return GetSectionBool(a_network + ":" + a_contact, a_key, GetSectionBool(a_contact, a_key, a_default));
	}
}


std::wstring CBlowIni::GetSectionValue(const std::string& a_name, const wchar_t* a_key) const
{
	const std::wstring l_section = UnicodeFromCp(m_noLegacy ? CP_UTF8 : CP_ACP, FixContactName(a_name));
	wchar_t l_value[4096] = {0};
	::GetPrivateProfileStringW(l_section.c_str(), a_key, L"", l_value, _countof(l_value), m_iniPath.c_str());
	return l_value;
}


bool CBlowIni::SetSectionValue(const std::string& a_name, const wchar_t* a_key, const wchar_t* a_value) const
{
	const std::string l_iniSection = FixContactName(a_name);
	std::wstring l_iniSectionW;

	bool l_success = true;

	if(m_noLegacy)
	{
		l_iniSectionW = UnicodeFromCp(CP_UTF8, l_iniSection);
		l_success = (::WritePrivateProfileStringW(l_iniSectionW.c_str(), a_key, a_value, m_iniPath.c_str()) != 0);
	}
	else
	{
		const std::string l_ansiFileName = UnicodeToCp(CP_ACP, m_iniPath),
			l_ansiValue = a_value ? UnicodeToCp(CP_ACP, a_value) : std::string(),
			l_ansiKey = UnicodeToCp(CP_ACP, a_key);

		l_iniSectionW = UnicodeFromCp(CP_ACP, l_iniSection);

		if(::WritePrivateProfileStringA(l_iniSection.c_str(), l_ansiKey.c_str(), a_value ? l_ansiValue.c_str() : nullptr, l_ansiFileName.c_str()) == 0)
		{
			l_success = (::WritePrivateProfileStringW(l_iniSectionW.c_str(), a_key, a_value, m_iniPath.c_str()) != 0);
		}
	}

	return l_success;
}


bool CBlowIni::SetSectionBool(const std::string& a_network, const std::string& a_contact, const wchar_t* a_key, bool a_value) const
{
	wchar_t l_buf[3] = {0};
	swprintf_s(l_buf, 2, L"%d", (a_value ? 1 : 0));

	bool l_result = SetSectionValue(a_network + ":" + a_contact, a_key, l_buf);

	if(!m_noLegacy)
	{
		// (over)write, legacy style:
		l_result = SetSectionValue(a_contact, a_key, l_buf) || l_result;
	}

	return l_result;
}
