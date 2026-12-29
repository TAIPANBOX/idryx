Feature: What one source says of who an agent acts for never hides what another says

  An agent had one delegation chain, and the last source to name one replaced
  the others'. An admin principal in the inventory went unfound once a bus event
  named somebody else. Every source now keeps its own chain, and every answer is
  given over all of them.

  Scenario: an admin one source names is found whatever another says
    Given an inventory and a bus that name different principals for one agent, one of them an admin
    When they are loaded in either order
    Then the agent is found to reach the admin, and the finding names the source that says so
  # @test:TestAnAdminOneSourceNamesIsFoundWhateverAnotherSays

  Scenario: the same from the files and from the database
    Given sources that disagree on who an agent acts for
    When they are read from files, and loaded into Postgres one after another
    Then every detector gives the same answer over both
  # @test:TestEveryDetectorAnswersTheSameOverPostgres

  Scenario: another source never takes anything from what an agent reaches
    Given any chains from several sources, with cycles between them
    When the walk goes over all of them
    Then it ends, reaches everything any one source alone leads to, and is no less deep
  # @test:TestAnotherSourceNeverTakesFromAWalk

  Scenario: two sources are not a deeper chain
    Given two sources that name one principal each
    When the delegation depth is asked for
    Then it is one
  # @test:TestDepthIsOfOneChain

  Scenario: every producer on the bus is heard
    Given one agent in the events of two producers, the first event naming nobody
    When they are read from one file and from two files of a glob
    Then the agent has the chain of each producer
  # @test:TestEveryProducersChainIsRead

  Scenario: a chain stored before its source was recorded still counts
    Given a database whose chains have no source
    When this release opens it and other sources are loaded
    Then that chain is still followed, and it is counted until an operator removes it
  # @test:TestPgAChainWithNoRecordedSourceIsKeptAndCounted

  Scenario: an earlier release can still run on the upgraded database
    Given a database with a chain per source
    When release 1.4.2 or 1.4.3 starts on it, reads it and loads into it
    Then it starts, reads every principal and stores what it loads
  # @test:TestPgEarlierReleasesRunOnAChainPerSource

  Scenario: the dashboard draws what the detectors decide by
    Given an agent two sources describe
    When its delegation chain is opened
    Then the chain, the source of each link and the blast radius come from the server's walk
  # @test:TestDelegationIsTheDetectorsWalk
