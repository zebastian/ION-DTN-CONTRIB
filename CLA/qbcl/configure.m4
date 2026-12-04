# -*- Autoconf -*- Qubicle CLA configure fragment (m4_include'd by ./configure.ac).

AC_ARG_ENABLE([cla-qbcl],
  [AS_HELP_STRING([--enable-cla-qbcl], [build the Qubicle CLA (CLA/qbcl)])],
  [enable_cla_qbcl=$enableval], [enable_cla_qbcl=])
test -z "$enable_cla_qbcl" && enable_cla_qbcl=$contrib_default

AS_IF([test "x$enable_cla_qbcl" = xyes], [
  contrib_selected=yes
  AC_CHECK_PROG([PKG_CONFIG], [pkg-config], [pkg-config], [no])
  AS_IF([test "x$PKG_CONFIG" = xno],
    [AC_MSG_ERROR([pkg-config not found; needed to locate ngtcp2/gnutls.])])
  qbcl_mods="libngtcp2 libngtcp2_crypto_gnutls gnutls"
  AS_IF([$PKG_CONFIG --exists "$qbcl_mods"], [],
    [AC_MSG_ERROR([ngtcp2 + GnuTLS not found. Install libngtcp2-dev libngtcp2-crypto-gnutls-dev libgnutls28-dev, or pass --disable-cla-qbcl.])])
  QBCL_CFLAGS=`$PKG_CONFIG --cflags $qbcl_mods`
  QBCL_LIBS=`$PKG_CONFIG --libs $qbcl_mods`
])
AC_SUBST([QBCL_CFLAGS])
AC_SUBST([QBCL_LIBS])

AM_CONDITIONAL([ENABLE_CLA_QBCL], [test "x$enable_cla_qbcl" = xyes])
AC_CONFIG_FILES([CLA/qbcl/Makefile])
contrib_status="$contrib_status
    CLA/qbcl ........ $enable_cla_qbcl"
