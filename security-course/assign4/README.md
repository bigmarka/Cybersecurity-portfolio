# 04 · Supply-Chain Simulation and Detection

Course identifier placeholder: `<_your_string_>`.

The exercise took place in an isolated Ubuntu VM. It paired a red-team simulation of a modified Python dependency with blue-team investigation of file integrity alerts and matching content.

## Red team

The scenario modeled a change to Paramiko, a dependency used by Fabric. A normal Fabric session against localhost exercised the modified dependency. The lab used a harmless marker file as evidence that the simulated change had run.

## Blue team

OSSEC Syscheck monitored the installed dependency and the lab output directory. In the recorded run, its new-file alerts showed the dependency file appearing first and the marker file appearing shortly afterward.

A retrospective YARA scan found the same lab marker in the changed Python source, its compiled bytecode, and the marker file. The file-integrity alerts established when and where changes appeared. The content matches linked those artifacts to the same simulated event.

## What the exercise showed

An apparently normal application session can still involve a changed dependency. File-integrity monitoring and a case-specific content signature answered different parts of the investigation. The OSSEC timeline showed filesystem changes, while YARA helped scope the lab artifacts that shared the marker.
