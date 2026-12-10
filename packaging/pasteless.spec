# The .rpm file of pasteless and couldyou (ADR 0040). packaging/build-rpm.sh
# builds the programs and the file of the terms, and it calls rpmbuild with
# these definitions: version, srcdir.
Name:           pasteless
Version:        %{version}
Release:        1
Summary:        Approval of the commands that an agent runs
License:        LicenseRef-pasteless-evaluation
URL:            https://github.com/pasteless-dev/pasteless
Requires:       bubblewrap

# The programs are static and ready. rpmbuild must not change them.
%global debug_package %{nil}
%global source_date_epoch_from_changelog 0
%global _build_id_links none
%global __os_install_post %{nil}

%description
Pasteless runs the commands of an agent in a sandbox, after a person
approves them. This package has pasteless (the runner and the approval
UI) and couldyou (the client, for the sandbox of the agent).

%install
install -D -m 755 %{srcdir}/pasteless %{buildroot}%{_bindir}/pasteless
install -D -m 755 %{srcdir}/couldyou %{buildroot}%{_bindir}/couldyou
install -D -m 644 %{srcdir}/copyright %{buildroot}%{_docdir}/pasteless/copyright
install -D -m 644 %{srcdir}/sandbox.sh %{buildroot}%{_docdir}/pasteless/examples/sandbox.sh
# The units of the user (design 2.1, 2.4). The package enables and starts none.
install -D -m 644 %{srcdir}/pasteless-relay.service %{buildroot}%{_prefix}/lib/systemd/user/pasteless-relay.service
install -D -m 644 %{srcdir}/pasteless-runner@.service %{buildroot}%{_prefix}/lib/systemd/user/pasteless-runner@.service

%files
%{_bindir}/pasteless
%{_bindir}/couldyou
%{_docdir}/pasteless/copyright
%{_docdir}/pasteless/examples/sandbox.sh
%{_prefix}/lib/systemd/user/pasteless-relay.service
%{_prefix}/lib/systemd/user/pasteless-runner@.service
