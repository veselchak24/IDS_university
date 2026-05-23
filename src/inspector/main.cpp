
#include "app/cliOptions.hpp"
#include "app/idsApp.hpp"

#include <iostream>

#if defined(IDS_HAS_SDL_UI)
#include "ui/sdlUi.hpp"
#endif

int main(int argc, char** argv) {
  CliOptions opts{};
  try {
    if (!parseCliOptions(argc, argv, opts)) {
      return 0;
    }
  } catch (const std::exception& e) {
    std::cerr << e.what() << "\n";
    printUsage(argv[0]);
    return 2;
  }

#if defined(IDS_HAS_SDL_UI)
  if (!cliOptionsImplyConsole(opts)) {
    const int code = runSdlUi(opts);
    if (code != 0) {
      std::cerr << "Ошибка интерфейса (код " << code << "). Попробуйте --cli для консоли.\n";
    }
    return code;
  }
#endif

  return runIdsApp(opts);
}
