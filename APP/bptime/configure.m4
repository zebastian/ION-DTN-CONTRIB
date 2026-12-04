# -*- Autoconf -*- bptime app configure fragment (m4_include'd by ./configure.ac).

AC_ARG_ENABLE([app-bptime],
  [AS_HELP_STRING([--enable-app-bptime],
     [build the bptime app (APP/bptime)])],
  [enable_app_bptime=$enableval], [enable_app_bptime=])
test -z "$enable_app_bptime" && enable_app_bptime=$contrib_default

AS_IF([test "x$enable_app_bptime" = xyes], [contrib_selected=yes])

AM_CONDITIONAL([ENABLE_APP_BPTIME],
  [test "x$enable_app_bptime" = xyes])
AC_CONFIG_FILES([APP/bptime/Makefile])
contrib_status="$contrib_status
    APP/bptime ...... $enable_app_bptime"
