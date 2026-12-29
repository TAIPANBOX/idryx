Feature: A graph kept in Postgres gives the same answers as the files it was loaded from

  Postgres did not keep which producer wrote an event. Every event read back
  had an empty source, so a detector that asks who said something found nobody,
  and its silence looked like a clean estate. The producer is now kept, an
  existing database is upgraded in place, and the database also remembers when
  each source was last loaded.

  Scenario: every detector gives the same answer from the files and from the database
    Given the same input read from the files and loaded into Postgres, an agent that goes round its web plane and two producers reporting one type at one instant among it
    When every detector and the AI inventory run over both graphs
    Then the findings, their severities and their wording are the same
  # @test:TestEveryDetectorAnswersTheSameOverPostgres

  Scenario: no field of the model is lost on the way through the database
    Given an identity and events with every field set, whatever fields the model has
    When they are stored in Postgres and read back
    Then every field is equal to what the in-memory graph holds
  # @test:TestPgSnapshotKeepsEverythingADetectorReads

  Scenario: an existing database is upgraded without loss and without a guess
    Given a database written by release 1.4.2, which recorded no producer
    When this release opens it, and later the same file is loaded again
    Then every old event is still there with its producer unknown, and the reload names the producer without adding a second copy
  # @test:TestPgUpgradeFrom142KeepsRowsAndInventsNoSource

  Scenario: release 1.4.2 can still run on the upgraded database
    Given a database this release has upgraded and loaded into
    When release 1.4.2 opens it and loads into it, and this release opens it again
    Then no event and no producer has been lost
  # @test:TestPgRollbackTo142AndForwardAgain

  Scenario: instances that start together all start
    Given an empty database, and one written by release 1.4.2
    When several instances open it in the same moment
    Then every one of them starts and no row is lost
  # @test:TestPgManyInstancesMigrateAtOnce

  Scenario: an instance waits while another one migrates
    Given an instance that is applying the schema
    When a second one starts
    Then it touches nothing until the first is done, and then starts
  # @test:TestPgAnInstanceWaitsForAnothersMigration

  Scenario: sources that describe one agent can be loaded one after another
    Given an inventory that lists an agent's grants, a passport that declares its models and two bus producers
    When they are loaded one at a time, in any order
    Then the agent is the same as when all of them are read from files
  # @test:TestPgSourcesLoadedInTurnMergeAsInMemory

  Scenario: a source loaded again takes back only what it said itself
    Given an agent described by an inventory, a passport and the bus
    When one of them is loaded again and no longer names a grant, a principal or a model it named
    Then that is gone, and what the other sources said is still there
  # @test:TestPgAReloadTakesBackOnlyWhatItsSourceSaid

  Scenario: a file on the bus cannot take back what an inventory said
    Given an identity whose grants, principal and models came from an inventory and a passport
    When a bus file named after an inventory, a log or the passport, whose lines claim that name, is loaded
    Then the identity and the findings about it are unchanged, and no load of that name is recorded
  # @test:TestABusFileCannotSpeakForAnInventory

  Scenario: a graph read during a load is not half of it
    Given a load that commits while the graph is being read
    When the graph is returned
    Then it holds the whole load or none of it
  # @test:TestPgSnapshotIsOneMoment

  Scenario: the database says which sources were read, when, and how much of each was refused
    Given loads of one source, of several producers in one glob, of an empty journal under another name, of one good line among ninety-nine bad, of a journal cut short, of a document of another kind and of data the database refused
    When the recorded loads are read
    Then every source that was read is there with its time and its number of refused records, and a source that was not read, not read to its end or not stored is not
  # @test:TestLoadRecordsWhichSourcesItRead
