// Known-answer tests: the OpenSSL EVP ECB code must match vectors produced by the original
// DirtIRC implementation (see tests/ecb-vectors.inc).
#include "fish-internal.h"
#include <cstdio>
#include <cstring>
#include <openssl/provider.h>

struct Vector
{
	const char* key;
	const char* plain;
	const char* cipher;
	const char* decrypted;
	int decryptResult;
};

static const Vector s_vectors[] = {
#include "ecb-vectors.inc"
};

static std::string FromHex(const char* a_hex)
{
	std::string l_out;
	for(size_t i = 0; a_hex[i] && a_hex[i + 1]; i += 2)
		l_out += static_cast<char>(std::stoi(std::string(a_hex + i, 2), nullptr, 16));
	return l_out;
}

int main(int argc, char** argv)
{
	// Same call the injector makes: load the legacy provider DLL by path.
	if(argc < 2 || !OSSL_PROVIDER_load(nullptr, argv[1]))
	{
		std::fputs("Could not load the OpenSSL legacy provider.\n", stderr);
		return 1;
	}

	int l_failures = 0;
	size_t l_count = 0;
	for(const Vector& v : s_vectors)
	{
		++l_count;
		const std::string l_key = FromHex(v.key);
		const std::string l_plain = FromHex(v.plain);
		const std::string l_expectedDec = FromHex(v.decrypted);

		// An empty plaintext (or a truncated-input vector) has no meaningful encrypt direction unless the
		// expected ciphertext is empty as well.
		if(*v.plain || !*v.cipher)
		{
			std::string l_enc;
			if(!blowfish_encrypt(l_plain, l_enc, l_key) || l_enc != v.cipher)
			{
				std::fprintf(stderr, "encrypt mismatch #%zu (key %zu bytes, plain %zu bytes): got '%s' want '%s'\n",
					l_count, l_key.size(), l_plain.size(), l_enc.c_str(), v.cipher);
				++l_failures;
			}
		}

		std::string l_dec;
		const int l_rc = blowfish_decrypt(v.cipher, l_dec, l_key);
		if(l_rc != v.decryptResult || (v.decryptResult >= 0 && l_dec != l_expectedDec))
		{
			std::fprintf(stderr, "decrypt mismatch #%zu (key %zu bytes): rc %d want %d\n",
				l_count, l_key.size(), l_rc, v.decryptResult);
			++l_failures;
		}
	}

	// Keys beyond 72 bytes are truncated like BF_set_key; an empty key is rejected; invalid alphabet must fail.
	std::string l_tmp, l_long, l_cut;
	if(!blowfish_encrypt("abcdefgh", l_long, std::string(72, 'k') + "extra") || !blowfish_encrypt("abcdefgh", l_cut, std::string(72, 'k'))
		|| l_long != l_cut || blowfish_encrypt("abc", l_tmp, ""))
	{
		std::fputs("Key length handling differs from BF_set_key.\n", stderr);
		++l_failures;
	}
	if(blowfish_decrypt("!!!!!!!!!!!!", l_tmp, "key") != -1)
	{
		std::fputs("Invalid alphabet was accepted.\n", stderr);
		++l_failures;
	}

	std::printf("%zu vectors, %d failure(s)\n", l_count, l_failures);
	return l_failures ? 1 : 0;
}
