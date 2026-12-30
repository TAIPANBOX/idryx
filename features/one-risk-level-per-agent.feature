Feature: every agent has one risk level, and it says what it stands on

  An operator asks which agent to look at first. idryx answers with one of five
  levels for each agent, critical, high, elevated, unknown or baseline, with the
  findings behind it and what could not be read. No data is unknown.

  Scenario: the level is the worst finding
    Given an agent with findings of several severities
    When its level is computed
    Then it is critical, high or elevated by the worst of them, and low and info findings are notes
  # @test:TestTheLevelIsTheHighestFinding

  Scenario: something the agent did and something else, both high, is critical
    Given a high behaviour finding and a high finding of another class
    When the level is computed
    Then it is critical and names both, and posture alone stays high
  # @test:TestBehaviourPlusAnotherClassAtHighIsCriticalAndPostureAloneIsNot

  Scenario: an agent nothing observed is unknown
    Given an agent and no source that was read
    When its level is computed
    Then it is unknown, never baseline, and every plane is listed as not read
  # @test:TestAnAgentNoPlaneObservedIsUnknownNeverBaseline

  Scenario: a source that is empty, stale, short or silent on the agent leaves no baseline
    Given a source with no record, an old one, one that refused records or one that lists others only
    When the level of an agent with no finding is computed
    Then it is unknown and the gap is named
  # @test:TestAPlaneLessThanReadIsUnknownNeverBaseline

  Scenario: a level with a gap under it is a lower bound
    Given a high finding and a plane that was not read
    When the level is computed
    Then it stays high and says at least
  # @test:TestAGapMakesAHigherLevelALowerBound

  Scenario: a finding of a window stops counting when the window ends
    Given a finding that says when it ends
    When the level is computed after that
    Then the finding is not a reason
  # @test:TestAReasonEndsWhenItsWindowDoes

  Scenario: a plane the operator does not run is declared out and printed
    Given --planes that leaves egress and mcp out
    When idryx risk runs
    Then they are printed as declared out and make no agent unknown
  # @test:TestADeclaredOutPlaneIsPrintedAndDoesNotMakeUnknown

  Scenario: a claim of an agent's name raises no level
    Given a critical finding about a claimed subject
    When levels are computed
    Then the claim has no level, and the agent it names is no higher for it
  # @test:TestAClaimedSubjectHasNoLevelAndRaisesNone

  Scenario: a claim of an agent's name takes baseline away
    Given an agent with no finding and a medium finding about a claim of its name
    When its level is computed
    Then it is unknown, and the reason says the finding is about a claim
  # @test:TestAFindingAboutAClaimTakesBaselineAway

  Scenario: a subject with findings and no level is listed
    Given findings about a claim and about an MCP server
    When idryx risk runs
    Then both are listed with detectors and severities, and no level
  # @test:TestASubjectWithFindingsAndNoLevelIsNamed

  Scenario: a file that reads short leaves no baseline
    Given a file of any source that is empty, or that holds a record that was refused
    When idryx risk runs
    Then its plane is not read, the file is named, and no agent is baseline
  # @test:TestAFileThatReadsShortLeavesNoBaseline

  Scenario: a journal declared quiet may be empty
    Given an empty journal beside a sound one and --quiet with its name
    When the levels are computed
    Then the plane is read and the journal is printed as declared quiet
  # @test:TestAJournalDeclaredQuietMayBeEmptyOrOld

  Scenario: a detector whose journal was not read is named
    Given a plane read from one stream of several
    When the levels are computed
    Then the detectors that read the other streams are named as unable to answer
  # @test:TestADetectorWhoseJournalWasNotReadIsNamedOnAReadPlane

  Scenario: a record from ahead raises nothing
    Given an event dated a year ahead
    When idryx risk runs
    Then no windowed detector counts it and its plane is not read
  # @test:TestARecordFromAheadRaisesNothing

  Scenario: the same graph gives the same bytes
    Given one estate loaded in two hundred orders
    When idryx risk runs on each
    Then the output is the same byte for byte
  # @test:TestSameGraphSameOutputByteForByte

  Scenario: Postgres gives the levels the files give
    Given an estate loaded into Postgres with idryx load
    When idryx risk runs with --db
    Then the document is the one the files give
  # @test:TestRiskOverPostgresIsTheRiskFromTheFiles

  Scenario: over Postgres the latest load of a file speaks for it
    Given an inventory loaded again without an agent
    When idryx risk runs with --db
    Then that agent is not observed, though the graph still holds what was said of it
  # @test:TestRiskOverPostgresGoesByTheLatestLoadOfEachFile

  Scenario: a bus file named as an inventory takes nothing from it
    Given an estate on record in Postgres and a file on the bus called agents.ndjson that is cut short
    When it is loaded
    Then every inventory of the estate is still on record as it was
  # @test:TestABusFileNamedAsAnInventoryLeavesItsRecordAlone

  Scenario: a load that ends half way vouches for nothing
    Given an estate loaded into Postgres and a second load that stops before its end
    When idryx risk runs with --db
    Then the plane of that file is not read until the file is loaded again
  # @test:TestALoadThatEndsHalfWayVouchesForNothing

  Scenario: the API gives the levels of the command
    Given the same sources, planes and quiet journals
    When /api/risk is asked and idryx risk runs with --format json
    Then both give the same bytes but for the time
  # @test:TestTheRiskRouteGivesTheBytesOfTheCommand

  Scenario: a graph that is not read again stops being evidence
    Given a served graph whose sources cannot be read again for 48 hours
    When /api/risk is asked
    Then its planes are stale and no agent is baseline
  # @test:TestAGraphThatIsNotReadAgainStopsBeingEvidence

  Scenario: the dashboard shows the level and what it stands on
    Given agents of several levels
    When the dashboard is opened
    Then each agent has its level, and opening one shows its reasons and what was not read
  # @test:TestTheDashboardShowsTheLevelAndWhatItStandsOn

  Scenario: a level that did not come is not baseline
    Given a dashboard whose request for the levels failed or left an agent out
    When the agent is drawn
    Then it says the level was not reported
  # @test:TestTheDashboardNeverDrawsAMissingLevelAsBaseline

  Scenario: a level is on the bus when it changes, not on each pass
    Given idryx serve with a risk journal, reading its sources again and again
    When an agent's level or reasons change, or do not
    Then a change is one record with the previous level, and no change is none
  # @test:TestTheSameLevelIsNotWrittenTwiceAndAChangeIs

  Scenario: a level that stands is refreshed once a day
    Given an agent whose last record is over 24 hours old
    When serve looks again and the level is the same
    Then it is written once more as a refresh
  # @test:TestALevelOlderThanADayIsWrittenAgainAsRefresh

  Scenario: a level on the bus names no person
    Given an agent whose findings name a person
    When its level is written
    Then the record holds detectors, severities and planes only
  # @test:TestRiskDataCarriesNoSummaryAndNoPerson

  Scenario: one journal has one writer
    Given two serve processes with one risk journal
    When both have levels to write
    Then one writes, and the other takes over when it ends
  # @test:TestTwoProcessesNeverWriteOneJournal

  Scenario: a journal that cannot be written does not stop the dashboard
    Given a risk journal in a directory that is not there
    When serve runs, and the directory appears
    Then the fault is said once, the dashboard answers, and the levels are written
  # @test:TestAJournalThatCannotBeWrittenDoesNotStopServe
