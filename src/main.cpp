#include <iostream>
#include "pcp/version.hpp"

int main(int argc, char* argv[]) {
  std::cout << pcp::get_version_string() << "\n";
  return 0;
}
