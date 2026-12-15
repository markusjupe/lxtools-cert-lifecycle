Summary: LXTools Certificate Lifecycle - Certificate expiry, chain & SSL profile mapping (iApps LX package)
Name: lxtools-cert-lifecycle
Version: 1.0.0
Release: 1
BuildArch: noarch
Group: Development/Tools
License: Proprietary
Packager: Markus Jupe

%define IAPP_INSTALL_DIR /var/config/rest/iapps/%{name}
%define _binary_payload w9.gzdio
%define _source_payload w9.gzdio
%define __os_install_post %{nil}

%description
Read-only web UI for the TLS certificate lifecycle on BIG-IP: expiry
overview with thresholds, mapping of certificates to client-ssl /
server-ssl profiles, HTTPS monitors and virtual servers, quick chain
check and renewal records. Includes an iControl LX worker at
/mgmt/shared/lxtools/cert-lifecycle for openssl based chain verification
and Applications LX registration.

%prep
rm -rf %{_builddir}/%{name}-%{version}
mkdir -p %{_builddir}/%{name}-%{version}
cp -r %{main}/src/nodejs %{main}/src/presentation %{_builddir}/%{name}-%{version}/

%install
rm -rf $RPM_BUILD_ROOT
mkdir -p $RPM_BUILD_ROOT%{IAPP_INSTALL_DIR}
cp -r %{_builddir}/%{name}-%{version}/* $RPM_BUILD_ROOT%{IAPP_INSTALL_DIR}/

%clean
rm -rf $RPM_BUILD_ROOT

%files
%defattr(-,restnoded,restnoded)
%{IAPP_INSTALL_DIR}
