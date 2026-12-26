# CTest bench_smoke driver: every bench binary at tiny iteration counts.
#
# This is a bit-rot and correctness gate, NOT a benchmark. It runs in the
# normal, ASan and UBSan builds, where absolute timings are meaningless, so
# it asserts only that each binary completes successfully -- the binaries
# themselves abort (BENCH_REQUIRE) on any protocol failure, a zero median,
# or socket buffers too small to run single-process.
# The environment block is the only part of a published measurement that is
# prose rather than a number, so it is the only part with no natural oracle --
# and it is exactly what makes a figure reproducible ("0.45 ms" on what?).
# These assertions give it one, here rather than in a new test, so the suite
# stays at 15. V3-2.
set(_required_keys "os" "cpu" "compiler" "build type" "liboqs" "ml-dsa backend" "ml-kem backend" "clock")
if(CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux")
  list(APPEND _required_keys "cpu scaling" "virtualization")
endif()

# CMake re-wraps a FATAL_ERROR message at about 80 columns, which splits the
# failed requirement across lines where no grep can find it -- so a mutation
# campaign saw only "bench_smoke FAILED" and could not say which check fired
# (audit finding F90). The STATUS line is printed verbatim.
function(smoke_fail text)
  message(STATUS "FAIL: bench_smoke: ${text}")
  message(FATAL_ERROR "bench_smoke FAILED: ${text}")
endfunction()

function(check_environment_block exe out)
  foreach(_key IN LISTS _required_keys)
    # TWO spaces: values are column-aligned, so a key is followed by several
    # spaces while a longer key sharing its prefix is followed by exactly one.
    # With a single space, "cpu scaling" satisfied the "cpu" requirement and a
    # deleted cpu line went unnoticed -- V3-2 mutation V1.
    if(NOT out MATCHES "\n  ${_key}  +([^\n]*)")
      smoke_fail("${exe} environment block has no '${_key}' line\n${out}")
    endif()
    set(_value "${CMAKE_MATCH_1}")
    string(STRIP "${_value}" _value)
    if(_value STREQUAL "")
      smoke_fail("${exe} reports '${_key}' with an empty value -- an unreadable fact must print unknown (<why>), never nothing")
    endif()
    # A value the binary could not read must SAY so, so a reader can tell a
    # measured fact from a missing one.
    if(_value MATCHES "^(unknown|\\(null\\))$")
      smoke_fail("${exe} reports '${_key}' as a bare '${_value}' with no reason")
    endif()
    # A negative number in an environment block is a sentinel that escaped,
    # never a measurement: sysctl_long() returns -1 for an absent key, and
    # "3 performance + -1 efficiency cores" reached a published block on
    # GitHub's macOS runner (V3-3). Anchored to a token boundary so version
    # strings like "clang-2100.1.1.101" and flags like "-O3" do not match.
    if(_value MATCHES "(^| )-[0-9]")
      smoke_fail("${exe} reports '${_key}' as '${_value}' -- a negative sentinel escaped instead of unknown (<why>)")
    endif()
  endforeach()
  # On Linux the cpu line must be derived from /proc/cpuinfo, not invented:
  # either it matches the model name read independently here, or it declares
  # itself unknown (arm64 has no model name field at all).
  if(CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux")
    string(REGEX MATCH "\n  cpu  +([^\n]*)" _m "${out}")
    set(_cpu "${CMAKE_MATCH_1}")
    set(_model "")
    if(EXISTS "/proc/cpuinfo")
      file(STRINGS "/proc/cpuinfo" _lines REGEX "^model name")
      if(_lines)
        list(GET _lines 0 _first)
        string(REGEX REPLACE "^model name[ \t]*:[ \t]*" "" _model "${_first}")
      endif()
    endif()
    if(_model STREQUAL "")
      if(NOT _cpu MATCHES "unknown \\(")
        smoke_fail("${exe} reports cpu '${_cpu}' but /proc/cpuinfo has no model name -- it must say unknown (<why>)")
      endif()
    else()
      # LITERAL containment, never MATCHES: a real x86_64 model name is
      # "Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz", in which "(R)" is a
      # regex capture group and "." matches anything. Compared as a pattern it
      # does not match itself -- it looks for "IntelR" -- so this check failed
      # on the first x86_64 machine it ever ran on, and would have passed on an
      # AMD runner whose model name happens to contain no metacharacters.
      string(FIND "${_cpu}" "${_model}" _idx)
      if(_idx LESS 0)
        smoke_fail("${exe} reports cpu '${_cpu}' which does not contain /proc/cpuinfo's model name '${_model}'")
      endif()
    endif()
  endif()
endfunction()

foreach(_exe "${BENCH_PRIMITIVES}" "${BENCH_HANDSHAKE}" "${BENCH_SESSION}" "${BENCH_AUTHD}" "${BENCH_DECOY}" "${BENCH_CT_TIMING}")
  message(STATUS "bench_smoke: ${_exe} --smoke")
  execute_process(COMMAND "${_exe}" --smoke RESULT_VARIABLE _rc OUTPUT_VARIABLE _out ERROR_VARIABLE _err)
  if(NOT _rc EQUAL 0)
    smoke_fail("${_exe} exited ${_rc}\n${_out}\n${_err}")
  endif()
  check_environment_block("${_exe}" "${_out}")
endforeach()
message(STATUS "bench_smoke: all bench binaries ran clean; environment blocks complete")
