Feature: What one source says of who an agent acts for never hides what another says

  An agent had one delegation chain, and the last source to name one replaced
  the others'. An admin principal in the inventory went unfound once a bus event
  named somebody else. Every distinct chain is now kept, and every answer is given
  over all of them.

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

  Scenario: another file of the same source hides nothing
    Given two files of one producer, or two lines of one file, that name different principals, one of them an admin
    When they are loaded in either order, as one glob or one by one
    Then the agent is found to reach the admin
  # @test:TestAnotherFileOfTheSameSourceHidesNothing

  Scenario: a chain is withdrawn by loading its file again without it
    Given a file that named two principals for an agent
    When it is loaded again naming one
    Then the other is gone, and what other files and sources said stays
  # @test:TestPgEveryChainOfEveryFileAsInMemory

  Scenario: another chain never takes anything from what an agent reaches
    Given any chains from several sources, with cycles between them
    When the walk goes over all of them
    Then it ends, reaches everything any one of them alone leads to, and is no less deep
  # @test:TestAnotherChainNeverTakesFromAWalk

  Scenario: several sources are not a deeper chain
    Given a principal that three sources name one principal each for
    When the delegation depth of an agent that acts for it is asked for
    Then it is two
  # @test:TestDepthIsTheLongestLine

  Scenario: every producer on the bus is heard
    Given one agent in the events of two producers, the first event naming nobody
    When they are read from one file and from two files of a glob
    Then the agent has every chain of each producer
  # @test:TestEveryChainOfEveryFileIsRead

  Scenario: a source cannot pass for the inventory
    Given a bus file whose name looks like the inventory's
    When it names an admin for an agent
    Then the finding shows the name quoted and escaped, and says that nothing declares the stream
  # @test:TestAFileNamedLikeAnInventoryDoesNotPassForIt

  Scenario: the inventory's admin is not pushed out of the finding
    Given a bus source that names more admins than a finding spells out
    When the inventory names one as well
    Then the inventory's is named first, and what is left out is counted by kind
  # @test:TestTheInventorysAdminIsNamedFirst

  Scenario: an admin is named however many chains a file has
    Given a file with more chains for an agent than are kept in order, one of them with an admin
    When the detectors run
    Then the finding names the admin and says that the depth is at least what it shows
  # @test:TestAChainWithNoOrderStillNamesTheAdmin

  Scenario: many users and no admin are not a finding
    Given an agent that acts for 10,000 users, none of whom holds admin
    When the detectors run
    Then there is no finding of excessive agency for it
  # @test:TestAnAdminIsNamedHoweverManyChainsAFileHas

  Scenario: a file is known by its whole name
    Given an admin that tokenfuse.ndjson names for an agent
    When tokenfuse.log names somebody else for the same agent
    Then the agent is still found to reach the admin
  # @test:TestTheNameOfAFileIsItsWholeName

  Scenario: a chain longer than the specification allows hides nothing
    Given an event of an agent whose on_behalf_of has 33 entries
    When the file is read and the detectors run
    Then the agent, the event and every principal are there, and the findings say that the depth is at least what they show
  # @test:TestALongChainHidesNeitherTheAgentNorWhatItDid

  Scenario: sources stand in one order wherever they are listed
    Given an inventory, a declared stream and a file nothing declares that all name principals for one agent
    When the finding, the rotation advice, the API and the dashboard list them
    Then the inventory comes first and the undeclared file last, and no principal of the inventory is left out
  # @test:TestSourcesStandInOneOrderEverywhere

  Scenario: a file nothing declares is listed with the way to remove it
    Given a chain from such a file, read once and so on record, whatever its name
    When any source is loaded
    Then the load prints the statement that removes that source and no other
  # @test:TestLoadListsTheChainSourcesWithNoLoadOnRecord

  Scenario: the operator's own source is not pushed out of that list
    Given 25 files nothing declares, whose names sort before a declared source's
    When none of them has a load on record
    Then the declared source is in the list, and one statement removes all the others
  # @test:TestTheRealSourceIsNotPushedOutOfTheStaleList

  Scenario: an operator withdraws the chains of one agent from one file
    Given an agent whose file no longer names it
    When the two documented statements are run
    Then the chains and the mark of that file are gone for that agent, and nothing else
  # @test:TestTheDocumentedStatementsWithdrawOneChain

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
