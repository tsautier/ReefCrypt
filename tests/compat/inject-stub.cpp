// Stand-in for fish_inject.dll in the compatibility harness.
// fish_10.dll registers its line engine with the module named fish_inject.dll when
// mIRC calls LoadDll. This stub accepts the registration so that compat.exe can drive
// the released engine callbacks (outgoing and incoming IRC lines) without hooking sockets.
#include "fish-inject-engine.h"

static const fish_inject_engine_t* s_engine = nullptr;

extern "C" __declspec(dllexport) int RegisterEngine(const fish_inject_engine_t* a_engine)
{
	if(!a_engine || a_engine->version != FISH_INJECT_ENGINE_VERSION)
		return 1;
	s_engine = a_engine;
	return 0;
}

extern "C" __declspec(dllexport) int UnregisterEngine(const fish_inject_engine_t* a_engine)
{
	if(a_engine == s_engine)
		s_engine = nullptr;
	return 0;
}

extern "C" __declspec(dllexport) const fish_inject_engine_t* CompatRegisteredEngine()
{
	return s_engine;
}
